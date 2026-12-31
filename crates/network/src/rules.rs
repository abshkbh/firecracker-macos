// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: Apache-2.0

//! The part of nftables that Exo's firewall uses, so that the rules it writes for Linux decide
//! here too. Anything else in the rules is an error.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

pub type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

/// What a rule can see of a packet.
#[derive(Debug, Clone, Copy)]
pub struct Packet {
    /// The guest sent it.
    pub from_guest: bool,
    pub protocol: Protocol,
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
    /// It belongs to a connection that was let through before.
    pub established: bool,
    /// It answers the side that opened the connection.
    pub reply: bool,
    /// A rule changed the destination of its connection.
    pub dnat: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Verdict(Verdict),
    Dnat(SocketAddrV4),
    Masquerade,
}

#[derive(Debug, Clone)]
enum Addresses {
    Networks(Vec<(u32, u32)>),
    Set(String),
}

#[derive(Debug, Clone)]
enum Match {
    From(String),
    To(String),
    Source(bool, Addresses),
    Destination(bool, Addresses),
    SourcePort(Protocol, Vec<u16>),
    DestinationPort(Protocol, Vec<u16>),
    Protocol(Protocol),
    Ipv6,
    Established,
    Reply,
    Dnat,
}

#[derive(Debug, Clone)]
struct Rule {
    matches: Vec<Match>,
    action: Action,
}

#[derive(Debug, Clone)]
struct Set {
    timeout: Duration,
    size: usize,
    elements: HashMap<Ipv4Addr, Instant>,
}

#[derive(Debug, Clone, Default)]
struct Table {
    chains: HashMap<String, Vec<Rule>>,
    sets: HashMap<String, Set>,
}

/// The rules of one VM. Without a table, nothing passes.
#[derive(Debug, Clone)]
pub struct Rules {
    interface: String,
    table: Option<(String, Table)>,
}

struct Tokens<'a>(std::iter::Peekable<std::vec::IntoIter<&'a str>>);

impl<'a> Tokens<'a> {
    fn new(line: &'a str) -> Self {
        let mut tokens = Vec::new();
        for word in line.split_whitespace() {
            let mut rest = word;
            while let Some(at) = rest.find([',', ';', '{', '}']) {
                if at > 0 {
                    tokens.push(&rest[..at]);
                }
                tokens.push(&rest[at..at + 1]);
                rest = &rest[at + 1..];
            }
            if !rest.is_empty() {
                tokens.push(rest);
            }
        }
        Self(tokens.into_iter().peekable())
    }

    fn next(&mut self) -> Result<&'a str> {
        self.0.next().ok_or_else(|| "unexpected end".into())
    }

    fn take(&mut self, token: &str) -> bool {
        self.0.next_if(|next| *next == token).is_some()
    }

    fn expect(&mut self, expected: &str) -> Result<()> {
        let token = self.next()?;
        (token == expected)
            .then_some(())
            .ok_or_else(|| format!("expected {expected}, got {token}"))
    }

    fn end(&mut self) -> Result<()> {
        self.0
            .next()
            .map_or(Ok(()), |token| Err(format!("unexpected {token}")))
    }

    /// One value, or several in braces.
    fn values(&mut self) -> Result<Vec<&'a str>> {
        if !self.take("{") {
            return Ok(vec![self.next()?]);
        }
        let mut values = vec![self.next()?];
        while !self.take("}") {
            self.expect(",")?;
            values.push(self.next()?);
        }
        Ok(values)
    }

    fn ports(&mut self) -> Result<Vec<u16>> {
        self.values()?.into_iter().map(parse).collect()
    }

    fn addresses(&mut self) -> Result<(bool, Addresses)> {
        let negated = self.take("!=");
        if let Some(set) = self.0.next_if(|next| next.starts_with('@')) {
            return Ok((negated, Addresses::Set(set[1..].into())));
        }
        let networks = self
            .values()?
            .into_iter()
            .map(|network| {
                let (address, prefix) = network.split_once('/').unwrap_or((network, "32"));
                let prefix: u32 = parse(prefix)?;
                let mask = u32::MAX
                    .checked_shl(32u32.checked_sub(prefix).ok_or("invalid prefix")?)
                    .unwrap_or(0);
                Ok((u32::from(parse::<Ipv4Addr>(address)?) & mask, mask))
            })
            .collect::<Result<_>>()?;
        Ok((negated, Addresses::Networks(networks)))
    }

    /// The family and the name of a table.
    fn table(&mut self) -> Result<&'a str> {
        self.expect("inet")?;
        self.next()
    }
}

fn parse<T: std::str::FromStr>(value: &str) -> Result<T> {
    value.parse().map_err(|_| format!("invalid value {value}"))
}

fn duration(value: &str) -> Result<Duration> {
    let digits = value.trim_end_matches(|letter: char| letter.is_ascii_alphabetic());
    let number: u64 = parse(digits)?;
    Ok(match &value[digits.len()..] {
        "ms" => Duration::from_millis(number),
        "s" => Duration::from_secs(number),
        "m" => Duration::from_secs(number * 60),
        "h" => Duration::from_secs(number * 3600),
        unit => return Err(format!("unknown unit {unit}")),
    })
}

fn rule(tokens: &mut Tokens<'_>) -> Result<Rule> {
    let mut matches = Vec::new();
    loop {
        let action = match tokens.next()? {
            "counter" => continue,
            "accept" => Action::Verdict(Verdict::Accept),
            "drop" => Action::Verdict(Verdict::Drop),
            "reject" => Action::Verdict(Verdict::Reject),
            "masquerade" => Action::Masquerade,
            "dnat" => {
                tokens.expect("ip")?;
                tokens.expect("to")?;
                Action::Dnat(parse(tokens.next()?)?)
            }
            "iifname" => {
                matches.push(Match::From(tokens.next()?.into()));
                continue;
            }
            "oifname" => {
                matches.push(Match::To(tokens.next()?.into()));
                continue;
            }
            "ip" => {
                let field = tokens.next()?;
                let (negated, addresses) = tokens.addresses()?;
                matches.push(match field {
                    "saddr" => Match::Source(negated, addresses),
                    "daddr" => Match::Destination(negated, addresses),
                    _ => return Err(format!("unknown field ip {field}")),
                });
                continue;
            }
            protocol @ ("tcp" | "udp") => {
                let protocol = if protocol == "tcp" {
                    Protocol::Tcp
                } else {
                    Protocol::Udp
                };
                let field = tokens.next()?;
                let ports = tokens.ports()?;
                matches.push(match field {
                    "sport" => Match::SourcePort(protocol, ports),
                    "dport" => Match::DestinationPort(protocol, ports),
                    _ => return Err(format!("unknown field {field}")),
                });
                continue;
            }
            "meta" => {
                matches.push(match (tokens.next()?, tokens.next()?) {
                    ("nfproto", "ipv6") => Match::Ipv6,
                    ("l4proto", "tcp") => Match::Protocol(Protocol::Tcp),
                    ("l4proto", "udp") => Match::Protocol(Protocol::Udp),
                    (key, value) => return Err(format!("unknown match meta {key} {value}")),
                });
                continue;
            }
            "ct" => {
                matches.push(match (tokens.next()?, tokens.next()?) {
                    ("state", "established") => {
                        // Related packets are errors about a connection. None get here.
                        if tokens.take(",") {
                            tokens.expect("related")?;
                        }
                        Match::Established
                    }
                    ("status", "dnat") => Match::Dnat,
                    ("direction", "reply") => Match::Reply,
                    (key, value) => return Err(format!("unknown match ct {key} {value}")),
                });
                continue;
            }
            token => return Err(format!("unknown expression {token}")),
        };
        tokens.end()?;
        return Ok(Rule { matches, action });
    }
}

impl Table {
    fn command(&mut self, kind: &str, tokens: &mut Tokens<'_>) -> Result<()> {
        let name = tokens.next()?.to_owned();
        match kind {
            "chain" => {
                tokens.expect("{")?;
                tokens.expect("type")?;
                tokens.next()?;
                tokens.expect("hook")?;
                // The chains are found by name below, so each has to be on its own hook.
                tokens.expect(&name)?;
                tokens.expect("priority")?;
                tokens.next()?;
                for token in [";", "policy", "accept", ";", "}"] {
                    tokens.expect(token)?;
                }
                self.chains.entry(name).or_default();
            }
            "set" => {
                for token in ["{", "type", "ipv4_addr", ";", "flags", "timeout", ";", "timeout"] {
                    tokens.expect(token)?;
                }
                let timeout = duration(tokens.next()?)?;
                tokens.expect(";")?;
                tokens.expect("size")?;
                let size = parse(tokens.next()?)?;
                tokens.expect(";")?;
                tokens.expect("}")?;
                self.sets.entry(name).or_insert(Set {
                    timeout,
                    size,
                    elements: HashMap::new(),
                });
            }
            "element" => {
                let set = self.sets.get_mut(&name).ok_or("no such set")?;
                let now = Instant::now();
                set.elements.retain(|_, expires| *expires > now);
                tokens.expect("{")?;
                loop {
                    let address = parse(tokens.next()?)?;
                    let timeout = if tokens.take("timeout") {
                        duration(tokens.next()?)?
                    } else {
                        set.timeout
                    };
                    // Like nftables, adding an element again does not extend its time.
                    set.elements.entry(address).or_insert(now + timeout);
                    if tokens.take("}") {
                        break;
                    }
                    tokens.expect(",")?;
                }
                if set.elements.len() > set.size {
                    return Err("set is full".into());
                }
            }
            "rule" => {
                let rule = rule(tokens)?;
                let chain = self.chains.get_mut(&name).ok_or("no such chain")?;
                chain.push(rule);
            }
            _ => return Err(format!("unknown object {kind}")),
        }
        tokens.end()
    }

    fn contains(&self, addresses: &Addresses, address: Ipv4Addr) -> bool {
        match addresses {
            Addresses::Networks(networks) => networks
                .iter()
                .any(|(network, mask)| u32::from(address) & mask == *network),
            Addresses::Set(name) => self
                .sets
                .get(name)
                .and_then(|set| set.elements.get(&address))
                .is_some_and(|expires| *expires > Instant::now()),
        }
    }

    fn matches(&self, interface: &str, condition: &Match, packet: &Packet) -> bool {
        match condition {
            Match::From(name) => packet.from_guest && name == interface,
            Match::To(name) => !packet.from_guest && name == interface,
            Match::Source(negated, addresses) => {
                self.contains(addresses, *packet.source.ip()) != *negated
            }
            Match::Destination(negated, addresses) => {
                self.contains(addresses, *packet.destination.ip()) != *negated
            }
            Match::SourcePort(protocol, ports) => {
                *protocol == packet.protocol && ports.contains(&packet.source.port())
            }
            Match::DestinationPort(protocol, ports) => {
                *protocol == packet.protocol && ports.contains(&packet.destination.port())
            }
            Match::Protocol(protocol) => *protocol == packet.protocol,
            // Such packets are dropped before they get to the rules.
            Match::Ipv6 => false,
            Match::Established => packet.established,
            Match::Reply => packet.reply,
            Match::Dnat => packet.dnat,
        }
    }
}

impl Rules {
    /// `interface` is the name that the VM has in the rules.
    pub fn new(interface: String) -> Self {
        Self {
            interface,
            table: None,
        }
    }

    /// Apply commands as `nft` would: all of them, or none if one has an error.
    pub fn apply(&mut self, commands: &str) -> Result<()> {
        let mut table = self.table.clone();
        for line in commands.lines().filter(|line| !line.trim().is_empty()) {
            Self::command(&mut table, &mut Tokens::new(line))
                .map_err(|error| format!("{error}: {line}"))?;
        }
        self.table = table;
        Ok(())
    }

    fn command(table: &mut Option<(String, Table)>, tokens: &mut Tokens<'_>) -> Result<()> {
        let command = tokens.next()?;
        let kind = tokens.next()?;
        let name = tokens.table()?;
        let known = table.as_ref().is_some_and(|(table, _)| table == name);
        match (command, kind) {
            ("add", "table") => {
                if !known {
                    if table.is_some() {
                        return Err("a VM has one table".into());
                    }
                    *table = Some((name.into(), Table::default()));
                }
                tokens.end()
            }
            ("delete" | "destroy", "table") => {
                if known {
                    *table = None;
                } else if command == "delete" {
                    return Err("no such table".into());
                }
                tokens.end()
            }
            ("add", _) => match table {
                Some((_, table)) if known => table.command(kind, tokens),
                _ => Err("no such table".into()),
            },
            _ => Err(format!("unknown command {command}")),
        }
    }

    fn first(&self, chain: &str, packet: &Packet) -> Option<Action> {
        let (_, table) = self.table.as_ref()?;
        table
            .chains
            .get(chain)?
            .iter()
            .find(|rule| {
                rule.matches
                    .iter()
                    .all(|condition| table.matches(&self.interface, condition, packet))
            })
            .map(|rule| rule.action)
    }

    /// Where a rule sends a new connection instead.
    pub fn redirect(&self, packet: &Packet) -> Option<SocketAddrV4> {
        match self.first("prerouting", packet) {
            Some(Action::Dnat(destination)) => Some(destination),
            _ => None,
        }
    }

    /// The verdict on a packet, after a redirect. `local` tells that its other end is this Mac.
    pub fn verdict(&self, packet: &Packet, local: bool) -> Verdict {
        if self.table.is_none() {
            return Verdict::Drop;
        }
        let chain = match (local, packet.from_guest) {
            (false, _) => "forward",
            (true, true) => "input",
            // Exo has no rules for what the host itself sends.
            (true, false) => return Verdict::Accept,
        };
        match self.first(chain, packet) {
            Some(Action::Verdict(verdict)) => verdict,
            _ => Verdict::Accept,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As `network_firewall_rules` and `proxy_network_firewall_rules` in Exo write them.
    const DIRECT: &str = "add table inet t
add chain inet t input { type filter hook input priority filter; policy accept; }
add chain inet t forward { type filter hook forward priority filter; policy accept; }
add chain inet t postrouting { type nat hook postrouting priority srcnat; policy accept; }
add rule inet t input iifname v ct state established,related counter accept
add rule inet t input iifname v counter drop
add rule inet t forward iifname v meta nfproto ipv6 counter drop
add rule inet t forward iifname v ip saddr != 10.0.0.4/30 counter drop
add rule inet t forward iifname v ip daddr 192.168.7.0/24 counter accept
add rule inet t forward iifname v ip daddr { 10.0.0.0/8, 192.168.0.0/16 } counter reject
add rule inet t forward iifname v counter accept
add rule inet t forward oifname v ct state established,related counter accept
add rule inet t forward oifname v counter drop
add rule inet t postrouting ip saddr 10.0.0.4/30 counter masquerade
";
    const PROXY: &str = "add table inet t
add chain inet t prerouting { type nat hook prerouting priority dstnat; policy accept; }
add chain inet t input { type filter hook input priority filter; policy accept; }
add chain inet t forward { type filter hook forward priority filter; policy accept; }
add set inet t allowed_hosts { type ipv4_addr; flags timeout; timeout 1h; size 2; }
add rule inet t prerouting iifname v ip saddr 10.0.0.6 tcp dport 443 counter dnat ip to 127.0.0.1:9443
add rule inet t input iifname v ct status dnat ip daddr 127.0.0.1 tcp dport 9443 counter accept
add rule inet t input iifname v ct direction reply ct state established,related counter accept
add rule inet t input iifname v counter reject
add rule inet t forward iifname v ip daddr @allowed_hosts tcp dport { 22, 80 } counter accept
add rule inet t forward iifname v counter reject
add rule inet t forward oifname v ip saddr @allowed_hosts tcp sport { 22, 80 } ct state established,related counter accept
add rule inet t forward oifname v counter drop
";

    fn rules(commands: &str) -> Rules {
        let mut rules = Rules::new("v".into());
        rules.apply(commands).unwrap();
        rules
    }

    fn to(destination: &str) -> Packet {
        Packet {
            from_guest: true,
            protocol: Protocol::Tcp,
            source: "10.0.0.6:50000".parse().unwrap(),
            destination: destination.parse().unwrap(),
            established: false,
            reply: false,
            dnat: false,
        }
    }

    fn answer(packet: Packet) -> Packet {
        Packet {
            from_guest: false,
            source: packet.destination,
            destination: packet.source,
            established: true,
            reply: true,
            ..packet
        }
    }

    #[test]
    fn direct_rules() {
        let rules = rules(DIRECT);
        let public = to("1.1.1.1:80");
        assert_eq!(rules.verdict(&public, false), Verdict::Accept);
        assert_eq!(rules.verdict(&answer(public), false), Verdict::Accept);
        let unasked = Packet {
            established: false,
            ..answer(public)
        };
        assert_eq!(rules.verdict(&unasked, false), Verdict::Drop);
        assert_eq!(rules.verdict(&to("192.168.7.9:80"), false), Verdict::Accept);
        assert_eq!(rules.verdict(&to("192.168.8.9:80"), false), Verdict::Reject);
        assert_eq!(rules.verdict(&to("127.0.0.1:80"), true), Verdict::Drop);
        let spoofed = Packet {
            source: "10.0.0.9:1".parse().unwrap(),
            ..public
        };
        assert_eq!(rules.verdict(&spoofed, false), Verdict::Drop);
    }

    #[test]
    fn proxy_rules_and_admitted_addresses() {
        let mut rules = rules(PROXY);
        let proxy = rules.redirect(&to("1.1.1.1:443")).unwrap();
        assert_eq!(proxy, "127.0.0.1:9443".parse().unwrap());
        let redirected = Packet {
            dnat: true,
            ..to("127.0.0.1:9443")
        };
        assert_eq!(rules.verdict(&redirected, true), Verdict::Accept);
        // The proxy cannot be used directly.
        assert_eq!(rules.verdict(&to("127.0.0.1:9443"), true), Verdict::Reject);

        assert_eq!(rules.redirect(&to("1.1.1.1:22")), None);
        assert_eq!(rules.verdict(&to("1.1.1.1:22"), false), Verdict::Reject);
        rules
            .apply("add element inet t allowed_hosts { 1.1.1.1 timeout 1h, 2.2.2.2 timeout 20ms }")
            .unwrap();
        for host in ["1.1.1.1:22", "2.2.2.2:22"] {
            assert_eq!(rules.verdict(&to(host), false), Verdict::Accept);
            assert_eq!(rules.verdict(&answer(to(host)), false), Verdict::Accept);
        }
        assert_eq!(rules.verdict(&to("1.1.1.1:23"), false), Verdict::Reject);
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(rules.verdict(&to("2.2.2.2:22"), false), Verdict::Reject);
    }

    #[test]
    fn nothing_passes_without_rules_and_errors_change_nothing() {
        let packet = to("1.1.1.1:80");
        assert_eq!(
            Rules::new("v".into()).verdict(&packet, false),
            Verdict::Drop
        );
        let mut rules = rules(DIRECT);
        for commands in [
            "delete table inet t\nadd rule inet t forward accept",
            "add rule inet t forward ip ttl 1 accept",
            "add rule inet t forward accept accept",
            "add chain inet t other { type filter hook forward priority filter; policy accept; }",
            "add table inet other",
        ] {
            rules.apply(commands).unwrap_err();
            assert_eq!(rules.verdict(&packet, false), Verdict::Accept);
        }
        rules.apply("destroy table inet t").unwrap();
        assert_eq!(rules.verdict(&packet, false), Verdict::Drop);
    }
}
