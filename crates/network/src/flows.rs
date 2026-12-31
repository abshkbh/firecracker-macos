// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: Apache-2.0

//! The guest's connections, each continued by a socket of the host.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use smoltcp::iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Checksum, ChecksumCapabilities, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as StackInstant;
use smoltcp::wire::*;
use socket2::{Domain, Socket, Type};

use crate::rules::{Packet, Protocol, Rules, Verdict};
use crate::{Config, MAX_FRAME, Request};

/// The header that Firecracker puts before each packet, `virtio_net_hdr_v1`.
const VNET_HEADER: usize = 12;
const MTU: usize = 1500;
const MAC: EthernetAddress = EthernetAddress([0x06, 0, 0xfc, 0xff, 0xff, 0xfe]);
const TCP_BUFFER: usize = 512 << 10;
const MAX_FLOWS: usize = 1024;
/// As long as Linux remembers UDP flows that were answered.
const UDP_TIMEOUT: Duration = Duration::from_secs(120);
/// How often flows are checked against rules that may have expired.
const CHECK_INTERVAL: Duration = Duration::from_secs(1);

type Frame = Vec<u8>;

/// Our end of the cable.
struct Cable {
    socket: UnixDatagram,
    received: VecDeque<Frame>,
    /// Packets that did not fit into the cable. No others are made while there are some.
    waiting: VecDeque<Frame>,
}

impl Cable {
    /// Send packets that wait. Returns whether all are gone.
    fn flush(&mut self) -> bool {
        while let Some(frame) = self.waiting.front() {
            match self.socket.send(frame) {
                Err(error)
                    if error.kind() == ErrorKind::WouldBlock
                        || error.raw_os_error() == Some(libc::ENOBUFS) =>
                {
                    return false;
                }
                // Other errors mean that the device is gone, and soon this process.
                _ => self.waiting.pop_front(),
            };
        }
        true
    }

    fn send(&mut self, length: usize, fill: impl FnOnce(&mut [u8])) {
        let mut frame = vec![0; VNET_HEADER + length];
        fill(&mut frame[VNET_HEADER..]);
        self.waiting.push_back(frame);
        self.flush();
    }

    /// Send an IP packet to the guest.
    fn send_ip(&mut self, guest: EthernetAddress, ip: Ipv4Repr, emit: impl FnOnce(&mut [u8])) {
        let header = EthernetRepr {
            src_addr: MAC,
            dst_addr: guest,
            ethertype: EthernetProtocol::Ipv4,
        };
        let length = header.buffer_len() + ip.buffer_len() + ip.payload_len;
        self.send(length, |frame| {
            let mut frame = EthernetFrame::new_unchecked(frame);
            header.emit(&mut frame);
            let mut packet = Ipv4Packet::new_unchecked(frame.payload_mut());
            ip.emit(&mut packet, &ChecksumCapabilities::default());
            emit(packet.payload_mut());
        });
    }
}

struct RxToken(Frame);
struct TxToken<'a>(&'a mut Cable);

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut result = None;
        self.0.send(len, |frame| result = Some(f(frame)));
        result.unwrap()
    }
}

impl phy::Device for Cable {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _: StackInstant) -> Option<(RxToken, TxToken<'_>)> {
        let frame = self.received.pop_front()?;
        Some((RxToken(frame), TxToken(self)))
    }

    fn transmit(&mut self, _: StackInstant) -> Option<TxToken<'_>> {
        self.flush().then(|| TxToken(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = MTU + 14;
        // The guest leaves checksums to the device, and nothing can change a packet on the way.
        capabilities.checksum.ipv4 = Checksum::Tx;
        capabilities.checksum.tcp = Checksum::Tx;
        capabilities
    }
}

/// The host's end of a TCP connection.
enum Host {
    Tcp(TcpStream),
    /// Someone on the host who connected to the guest.
    Control(UnixStream),
}

impl Host {
    fn fd(&self) -> RawFd {
        match self {
            Host::Tcp(stream) => stream.as_raw_fd(),
            Host::Control(stream) => stream.as_raw_fd(),
        }
    }

    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Host::Tcp(stream) => stream.read(buffer),
            Host::Control(stream) => stream.read(buffer),
        }
    }

    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        match self {
            Host::Tcp(stream) => stream.write(buffer),
            Host::Control(stream) => stream.write(buffer),
        }
    }

    fn finish(&self) -> io::Result<()> {
        match self {
            Host::Tcp(stream) => stream.shutdown(Shutdown::Write),
            Host::Control(stream) => stream.shutdown(Shutdown::Write),
        }
    }
}

struct TcpFlow {
    host: Host,
    handle: SocketHandle,
    /// The first packet, as the rules see it.
    first: Packet,
    /// The host sent everything it had to.
    host_done: bool,
    /// The host was told that the guest sent everything.
    guest_done: bool,
    /// The control connection was told that the guest accepted.
    answered: bool,
}

/// A connection the guest asked for, while the host connects.
struct Connecting {
    socket: Socket,
    first: Packet,
    /// The guest's packet, for when the host has connected.
    frame: Frame,
}

struct UdpFlow {
    socket: UdpSocket,
    first: Packet,
    used: Instant,
}

/// Both ends of a connection as the guest sees them: its own, and the other.
type Key = (SocketAddrV4, SocketAddrV4);

pub struct Network {
    host: Ipv4Addr,
    gateway: Ipv4Addr,
    guest: Ipv4Addr,
    /// Known once it sent something.
    guest_mac: Option<EthernetAddress>,
    rules: Rules,
    cable: Cable,
    interface: Interface,
    sockets: SocketSet<'static>,
    connecting: HashMap<Key, Connecting>,
    tcp: HashMap<Key, TcpFlow>,
    udp: HashMap<Key, UdpFlow>,
    requests: Receiver<Request>,
    woken: UnixStream,
    next_port: u16,
    checked: Instant,
    start: Instant,
    buffer: Vec<u8>,
}

fn would_block(error: &io::Error) -> bool {
    error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::Interrupted
}

/// Whether an address belongs to this Mac: only then can a socket be bound to it.
fn is_local(address: Ipv4Addr) -> bool {
    address.is_loopback()
        || address.is_unspecified()
        || UdpSocket::bind(SocketAddrV4::new(address, 0)).is_ok()
}

fn endpoint(address: SocketAddrV4) -> IpEndpoint {
    IpEndpoint::new((*address.ip()).into(), address.port())
}

impl Network {
    pub fn new(
        config: Config,
        rules: Rules,
        socket: UnixDatagram,
        requests: Receiver<Request>,
        woken: UnixStream,
    ) -> Self {
        let mut cable = Cable {
            socket,
            received: VecDeque::new(),
            waiting: VecDeque::new(),
        };
        let mut interface = Interface::new(
            InterfaceConfig::new(MAC.into()),
            &mut cable,
            StackInstant::ZERO,
        );
        interface.update_ip_addrs(|addresses| {
            // A guest's network has 4 addresses. The first of a snapshot's guest may be another.
            let _ = addresses.push(IpCidr::new(config.gateway.into(), 30));
        });
        // Accept packets to all addresses, since the guest's connections end here.
        interface.set_any_ip(true);
        let _ = interface.routes_mut().add_default_ipv4_route(config.gateway);
        Self {
            host: config.host,
            gateway: config.gateway,
            guest: config.guest,
            guest_mac: None,
            rules,
            cable,
            interface,
            sockets: SocketSet::new(Vec::new()),
            connecting: HashMap::new(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            requests,
            woken,
            next_port: 49152,
            checked: Instant::now(),
            start: Instant::now(),
            buffer: vec![0; MAX_FRAME],
        }
    }

    fn now(&self) -> StackInstant {
        StackInstant::from_micros(self.start.elapsed().as_micros() as i64)
    }

    pub fn run(&mut self) {
        loop {
            self.wait();
            self.receive();
            self.handle_requests();
            self.finish_connecting();
            loop {
                let now = self.now();
                self.interface
                    .poll(now, &mut self.cable, &mut self.sockets);
                if !self.relay_tcp() {
                    break;
                }
            }
            self.relay_udp();
            if self.checked.elapsed() >= CHECK_INTERVAL {
                self.check_flows();
            }
        }
    }

    /// Wait until there is something to do.
    fn wait(&mut self) {
        let mut fds = Vec::with_capacity(2 + self.tcp.len() + self.udp.len());
        let mut add = |fd, events| {
            fds.push(libc::pollfd {
                fd,
                events,
                revents: 0,
            })
        };
        add(self.cable.socket.as_raw_fd(), libc::POLLIN);
        add(self.woken.as_raw_fd(), libc::POLLIN);
        for connecting in self.connecting.values() {
            add(connecting.socket.as_raw_fd(), libc::POLLOUT);
        }
        for flow in self.tcp.values() {
            let socket = self.sockets.get::<tcp::Socket>(flow.handle);
            let mut events = 0;
            if !flow.host_done && socket.can_send() {
                events |= libc::POLLIN;
            }
            if socket.can_recv() {
                events |= libc::POLLOUT;
            }
            // Without events, a closed one would still wake this thread up all the time.
            if events != 0 {
                add(flow.host.fd(), events);
            }
        }
        for flow in self.udp.values() {
            add(flow.socket.as_raw_fd(), libc::POLLIN);
        }
        let mut timeout = Duration::from_secs(3600);
        if !self.tcp.is_empty() || !self.udp.is_empty() || !self.connecting.is_empty() {
            timeout = CHECK_INTERVAL.saturating_sub(self.checked.elapsed());
        }
        if !self.cable.waiting.is_empty() {
            // macOS does not tell when a datagram socket has room again.
            timeout = Duration::from_millis(1);
        }
        let now = self.now();
        if let Some(delay) = self.interface.poll_delay(now, &self.sockets) {
            timeout = timeout.min(delay.into());
        }
        // Rounded up, to not come back too early again and again.
        let milliseconds = timeout.as_micros().div_ceil(1000) as i32;
        // SAFETY: `fds` is a valid array of that length.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as u32, milliseconds) };
        while self.woken.read(&mut self.buffer).is_ok_and(|size| size > 0) {}
    }

    /// Take the packets that the guest sent.
    fn receive(&mut self) {
        // Not all at once, so that other flows get their turn.
        for _ in 0..256 {
            let Ok(size) = self.cable.socket.recv(&mut self.buffer) else {
                return;
            };
            if size > VNET_HEADER {
                let frame = self.buffer[VNET_HEADER..size].to_vec();
                // Packets that are not understood are dropped.
                let _ = self.receive_frame(frame);
            }
        }
    }

    fn receive_frame(&mut self, frame: Frame) -> smoltcp::wire::Result<()> {
        let ethernet = EthernetFrame::new_checked(&frame[..])?;
        match ethernet.ethertype() {
            EthernetProtocol::Arp => {
                let arp = ArpRepr::parse(&ArpPacket::new_checked(ethernet.payload())?)?;
                let ArpRepr::EthernetIpv4 {
                    target_protocol_addr,
                    ..
                } = arp
                else {
                    return Ok(());
                };
                if target_protocol_addr == self.gateway || ethernet.dst_addr() == MAC {
                    self.cable.received.push_back(frame);
                }
                return Ok(());
            }
            EthernetProtocol::Ipv4 => (),
            _ => return Ok(()),
        }
        let guest = ethernet.src_addr();
        let ip = Ipv4Packet::new_checked(ethernet.payload())?;
        if ip.more_frags() || ip.frag_offset() != 0 {
            return Ok(());
        }
        let (source, destination) = (ip.src_addr(), ip.dst_addr());
        self.guest_mac = Some(guest);
        match ip.next_header() {
            IpProtocol::Tcp => {
                let segment = TcpPacket::new_checked(ip.payload())?;
                let key = (
                    SocketAddrV4::new(source, segment.src_port()),
                    SocketAddrV4::new(destination, segment.dst_port()),
                );
                if segment.syn() && !segment.ack() {
                    self.open_tcp(key, frame);
                } else {
                    // The stack resets those that belong to no connection.
                    self.cable.received.push_back(frame);
                }
            }
            IpProtocol::Udp => {
                let datagram = UdpPacket::new_checked(ip.payload())?;
                let key = (
                    SocketAddrV4::new(source, datagram.src_port()),
                    SocketAddrV4::new(destination, datagram.dst_port()),
                );
                self.send_udp(key, datagram.payload(), &ip);
            }
            IpProtocol::Icmp if destination == self.gateway => {
                self.cable.received.push_back(frame);
            }
            _ => (),
        }
        Ok(())
    }

    /// Ask the rules about a new connection. Returns its first packet after a redirect, if it may
    /// be made, and answers the guest otherwise.
    fn admit(&mut self, protocol: Protocol, key: Key, ip: &Ipv4Packet<&[u8]>) -> Option<Packet> {
        let mut packet = Packet {
            from_guest: true,
            protocol,
            source: key.0,
            destination: key.1,
            established: false,
            reply: false,
            dnat: false,
        };
        if let Some(destination) = self.rules.redirect(&packet) {
            packet.destination = destination;
            packet.dnat = true;
        }
        // Nobody listens at the gateway.
        let verdict = if *key.1.ip() == self.gateway {
            Verdict::Reject
        } else if self.tcp.len() + self.udp.len() + self.connecting.len() >= MAX_FLOWS {
            Verdict::Drop
        } else {
            let local = is_local(*packet.destination.ip());
            self.rules.verdict(&packet, local)
        };
        if verdict == Verdict::Reject {
            self.reject(ip);
        }
        (verdict == Verdict::Accept).then_some(packet)
    }

    /// Answer a packet as the `reject` of nftables does.
    fn reject(&mut self, rejected: &Ipv4Packet<&[u8]>) {
        let Some(guest) = self.guest_mac else { return };
        let checksums = ChecksumCapabilities::ignored();
        let Ok(header) = Ipv4Repr::parse(rejected, &checksums) else {
            return;
        };
        let data = rejected.payload();
        let icmp = Icmpv4Repr::DstUnreachable {
            reason: Icmpv4DstUnreachable::PortUnreachable,
            header,
            data: &data[..data.len().min(8)],
        };
        let ip = Ipv4Repr {
            src_addr: self.gateway,
            dst_addr: rejected.src_addr(),
            next_header: IpProtocol::Icmp,
            payload_len: icmp.buffer_len(),
            hop_limit: 64,
        };
        self.cable.send_ip(guest, ip, |payload| {
            icmp.emit(
                &mut Icmpv4Packet::new_unchecked(payload),
                &ChecksumCapabilities::default(),
            );
        });
    }

    fn open_tcp(&mut self, key: Key, frame: Frame) {
        if self.connecting.contains_key(&key) {
            // The guest repeats itself while it waits.
            return;
        }
        if let Some(flow) = self.tcp.get(&key) {
            let socket = self.sockets.get::<tcp::Socket>(flow.handle);
            if socket.state() == tcp::State::SynReceived {
                self.cable.received.push_back(frame);
                return;
            }
            // The guest uses the port again.
            self.close_tcp(key);
        }
        let ethernet = EthernetFrame::new_unchecked(&frame[..]);
        let ip = Ipv4Packet::new_unchecked(ethernet.payload());
        let Some(first) = self.admit(Protocol::Tcp, key, &ip) else {
            return;
        };
        let connect = || {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
            socket.set_nonblocking(true)?;
            socket.set_tcp_nodelay(true)?;
            match socket.connect(&first.destination.into()) {
                Err(error) if error.raw_os_error() != Some(libc::EINPROGRESS) => Err(error),
                _ => Ok(socket),
            }
        };
        match connect() {
            Ok(socket) => {
                let connecting = Connecting {
                    socket,
                    first,
                    frame,
                };
                self.connecting.insert(key, connecting);
            }
            // Without a connection, the stack resets it.
            Err(_) => self.refuse_tcp(frame),
        }
    }

    /// Reset a connection that the guest asked for.
    fn refuse_tcp(&mut self, frame: Frame) {
        self.cable.received.push_back(frame);
    }

    fn finish_connecting(&mut self) {
        let done: Vec<Key> = self
            .connecting
            .iter()
            .filter(|(_, connecting)| {
                let mut poll = libc::pollfd {
                    fd: connecting.socket.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: `poll` is one valid pollfd.
                unsafe { libc::poll(&mut poll, 1, 0) == 1 }
            })
            .map(|(key, _)| *key)
            .collect();
        for key in done {
            let connecting = self.connecting.remove(&key).unwrap();
            match connecting.socket.take_error() {
                Ok(None) => (),
                Ok(Some(error)) if error.kind() == ErrorKind::TimedOut => continue,
                _ => {
                    self.refuse_tcp(connecting.frame);
                    continue;
                }
            }
            let mut socket = new_tcp_socket();
            if socket.listen(endpoint(key.1)).is_err() {
                self.refuse_tcp(connecting.frame);
                continue;
            }
            let flow = TcpFlow {
                host: Host::Tcp(connecting.socket.into()),
                handle: self.sockets.add(socket),
                first: connecting.first,
                host_done: false,
                guest_done: false,
                answered: true,
            };
            self.tcp.insert(key, flow);
            // The socket takes this packet before any other, and with it the guest's port.
            self.cable.received.push_back(connecting.frame);
            let now = self.now();
            self.interface
                .poll(now, &mut self.cable, &mut self.sockets);
        }
    }

    fn close_tcp(&mut self, key: Key) {
        if let Some(flow) = self.tcp.remove(&key) {
            self.sockets.remove(flow.handle);
        }
    }

    fn handle_requests(&mut self) {
        while let Ok(request) = self.requests.try_recv() {
            match request {
                Request::Rules(commands, mut stream) => {
                    let answer = match self.rules.apply(&commands) {
                        Ok(()) => "ok\n".into(),
                        Err(error) => error,
                    };
                    self.check_flows();
                    let _ = stream.write_all(answer.as_bytes());
                }
                Request::Connect(port, mut stream) => {
                    if let Err(error) = self.connect_to_guest(port, &stream) {
                        let _ = stream.write_all(error.as_bytes());
                    }
                }
            }
        }
    }

    fn connect_to_guest(&mut self, port: u16, stream: &UnixStream) -> crate::rules::Result<()> {
        let guest = SocketAddrV4::new(self.guest, port);
        let key = (0..16384)
            .map(|_| {
                self.next_port = self.next_port.checked_add(1).unwrap_or(49152);
                (guest, SocketAddrV4::new(self.host, self.next_port))
            })
            .find(|key| !self.tcp.contains_key(key))
            .ok_or("no free port")?;
        let mut socket = new_tcp_socket();
        socket
            .connect(self.interface.context(), endpoint(guest), endpoint(key.1))
            .map_err(|error| error.to_string())?;
        stream
            .set_nonblocking(true)
            .map_err(|error| error.to_string())?;
        let flow = TcpFlow {
            host: Host::Control(stream.try_clone().map_err(|error| error.to_string())?),
            handle: self.sockets.add(socket),
            first: Packet {
                from_guest: false,
                protocol: Protocol::Tcp,
                source: key.1,
                destination: guest,
                established: false,
                reply: false,
                dnat: false,
            },
            host_done: false,
            guest_done: false,
            answered: false,
        };
        self.tcp.insert(key, flow);
        Ok(())
    }

    /// Move data between both ends of each connection. Returns whether there was any.
    fn relay_tcp(&mut self) -> bool {
        let mut progress = false;
        let mut closed = Vec::new();
        for (key, flow) in &mut self.tcp {
            let socket = self.sockets.get_mut::<tcp::Socket>(flow.handle);
            match relay(flow, socket) {
                Ok(moved) => progress |= moved,
                // One end is gone. Tell the other.
                Err(_) => {
                    socket.abort();
                    progress = true;
                }
            }
            if matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait) {
                closed.push((*key, socket.remote_endpoint().is_some()));
            }
        }
        for (key, aborting) in closed {
            if aborting {
                // Sends the reset.
                let now = self.now();
                self.interface
                    .poll(now, &mut self.cable, &mut self.sockets);
            }
            self.close_tcp(key);
        }
        progress
    }

    fn send_udp(&mut self, key: Key, data: &[u8], ip: &Ipv4Packet<&[u8]>) {
        if !self.udp.contains_key(&key) {
            let Some(first) = self.admit(Protocol::Udp, key, ip) else {
                return;
            };
            let connect = || {
                let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
                socket.connect(first.destination)?;
                socket.set_nonblocking(true)?;
                io::Result::Ok(socket)
            };
            let Ok(socket) = connect() else {
                self.reject(ip);
                return;
            };
            let flow = UdpFlow {
                socket,
                first,
                used: Instant::now(),
            };
            self.udp.insert(key, flow);
        }
        let flow = self.udp.get_mut(&key).unwrap();
        flow.used = Instant::now();
        if let Err(error) = flow.socket.send(data)
            && error.kind() == ErrorKind::ConnectionRefused
        {
            self.udp.remove(&key);
            self.reject(ip);
        }
    }

    fn relay_udp(&mut self) {
        let Some(guest) = self.guest_mac else { return };
        for (key, flow) in &mut self.udp {
            while let Ok(size) = flow.socket.recv(&mut self.buffer) {
                flow.used = Instant::now();
                let data = &self.buffer[..size];
                let udp = UdpRepr {
                    src_port: key.1.port(),
                    dst_port: key.0.port(),
                };
                let length = udp.header_len() + size;
                let ip = Ipv4Repr {
                    src_addr: *key.1.ip(),
                    dst_addr: *key.0.ip(),
                    next_header: IpProtocol::Udp,
                    payload_len: length,
                    hop_limit: 64,
                };
                // Larger ones would need fragments.
                if ip.buffer_len() + length > MTU {
                    continue;
                }
                self.cable.send_ip(guest, ip, |payload| {
                    udp.emit(
                        &mut UdpPacket::new_unchecked(payload),
                        &(*key.1.ip()).into(),
                        &(*key.0.ip()).into(),
                        size,
                        |payload| payload.copy_from_slice(data),
                        &ChecksumCapabilities::default(),
                    );
                });
            }
        }
    }

    /// End the flows that the rules do not let through anymore, and UDP flows without use.
    fn check_flows(&mut self) {
        self.checked = Instant::now();
        let rules = &self.rules;
        let mut local = HashMap::new();
        let mut allowed = |first: &Packet| {
            let other = if first.from_guest {
                first.destination
            } else {
                first.source
            };
            // The host's address for the guest is not one of the Mac's.
            let local = !first.from_guest
                || *local
                    .entry(*other.ip())
                    .or_insert_with(|| is_local(*other.ip()));
            let first = Packet {
                established: true,
                ..*first
            };
            let answer = Packet {
                from_guest: !first.from_guest,
                source: first.destination,
                destination: first.source,
                reply: true,
                ..first
            };
            [first, answer]
                .iter()
                .all(|packet| rules.verdict(packet, local) == Verdict::Accept)
        };
        self.udp
            .retain(|_, flow| flow.used.elapsed() < UDP_TIMEOUT && allowed(&flow.first));
        self.connecting
            .retain(|_, connecting| allowed(&connecting.first));
        let ended: HashSet<Key> = self
            .tcp
            .iter()
            .filter(|(_, flow)| !allowed(&flow.first))
            .map(|(key, _)| *key)
            .collect();
        for key in &ended {
            let handle = self.tcp[key].handle;
            self.sockets.get_mut::<tcp::Socket>(handle).abort();
        }
        if !ended.is_empty() {
            self.relay_tcp();
        }
    }
}

fn new_tcp_socket() -> tcp::Socket<'static> {
    let buffer = || tcp::SocketBuffer::new(vec![0; TCP_BUFFER]);
    let mut socket = tcp::Socket::new(buffer(), buffer());
    // The guest and programs on the host decide themselves when to send.
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(None);
    socket
}

/// Move data between both ends of a connection. Returns whether there was any. An error means that
/// one of the ends is gone.
fn relay(flow: &mut TcpFlow, socket: &mut tcp::Socket<'_>) -> io::Result<bool> {
    let mut progress = false;
    if !flow.answered {
        match socket.state() {
            tcp::State::SynSent => return Ok(false),
            tcp::State::Closed => {
                let _ = flow.host.write(b"connection refused");
                return Ok(false);
            }
            _ => {
                flow.host.write(b"ok\n")?;
                flow.answered = true;
            }
        }
    }
    while socket.can_recv() {
        let mut result = Ok(0);
        let _ = socket.recv(|data| {
            result = flow.host.write(data);
            (*result.as_ref().unwrap_or(&0), ())
        });
        match result {
            Ok(_) => progress = true,
            Err(error) if would_block(&error) => break,
            Err(error) => return Err(error),
        }
    }
    let finished = matches!(
        socket.state(),
        tcp::State::CloseWait | tcp::State::LastAck | tcp::State::Closing | tcp::State::TimeWait
    );
    if finished && !flow.guest_done && !socket.can_recv() {
        flow.guest_done = true;
        flow.host.finish()?;
    }
    while !flow.host_done && socket.can_send() {
        let mut result = Ok(0);
        let _ = socket.send(|buffer| {
            result = flow.host.read(buffer);
            (*result.as_ref().unwrap_or(&0), ())
        });
        match result {
            Ok(0) => {
                flow.host_done = true;
                socket.close();
                progress = true;
            }
            Ok(_) => progress = true,
            Err(error) if would_block(&error) => break,
            Err(error) => return Err(error),
        }
    }
    Ok(progress)
}
