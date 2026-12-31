// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: Apache-2.0

//! The network of a VM on macOS. On Linux, Firecracker opens a TAP device in a network namespace,
//! and the kernel routes, filters and translates what the guest sends. macOS lets only root do
//! that. So here a thread of Firecracker is the other end of the cable: it ends the guest's TCP
//! connections and UDP flows, asks the [`rules`] about them, and continues them with sockets.
//!
//! The device `tap0` is described by a file of that name, a [`Config`]. Next to it, `tap0.sock`
//! takes one request per connection, a line and then:
//! * `nft`, then commands until the end of the stream: change the rules. Answers `ok`, or the error.
//! * `connect <port>`: connect to the guest. Answers `ok`, and is that connection from then on.

mod flows;
pub mod rules;

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::{Sender, channel};
use std::time::Duration;

use serde::Deserialize;
use socket2::{Domain, Socket, Type};

use crate::flows::Network;
use crate::rules::Rules;

/// What `ip` and `nft` set up on Linux.
#[derive(Debug, Deserialize)]
pub struct Config {
    /// The address of the TAP device, which is the gateway of the guest.
    pub gateway: Ipv4Addr,
    pub guest: Ipv4Addr,
    /// The address from which the host connects to the guest.
    pub host: Ipv4Addr,
    /// The name of the VM's interface in the rules.
    pub interface: String,
    /// Commands for `nft`.
    pub rules: String,
}

enum Request {
    Rules(String, UnixStream),
    Connect(u16, UnixStream),
}

/// The largest packet, with its headers. The guest sends these, as Linux's TAP takes them.
const MAX_FRAME: usize = 65536 + 64;
/// Room for packets on their way. The most that macOS allows without changing its settings.
const QUEUE: usize = 4 << 20;

/// Opens the device that the file at `path` describes. Returns the descriptor for its packets.
pub fn open(path: &Path) -> io::Result<OwnedFd> {
    let config: Config = serde_json::from_reader(std::fs::File::open(path)?)?;
    let mut rules = Rules::new(config.interface.clone());
    rules.apply(&config.rules).map_err(io::Error::other)?;

    // The socket belongs next to the file itself, also when `path` is a link to it. This doesn't
    // resolve the rest of the path, since paths of sockets can have at most 104 bytes.
    let control = std::fs::read_link(path)
        .unwrap_or_else(|_| path.to_owned())
        .with_extension("sock");
    let _ = std::fs::remove_file(&control);
    let listener = UnixListener::bind(&control)?;

    let (device, network) = Socket::pair(Domain::UNIX, Type::DGRAM, None)?;
    for socket in [&device, &network] {
        socket.set_send_buffer_size(MAX_FRAME)?;
        socket.set_recv_buffer_size(QUEUE)?;
        socket.set_nonblocking(true)?;
    }
    let (wake, woken) = UnixStream::pair()?;
    wake.set_nonblocking(true)?;
    woken.set_nonblocking(true)?;
    let (sender, requests) = channel();
    std::thread::Builder::new()
        .name("fc_net_control".into())
        .spawn(move || serve(&listener, &sender, &wake))?;
    let mut network = Network::new(
        config,
        rules,
        UnixDatagram::from(OwnedFd::from(network)),
        requests,
        woken,
    );
    std::thread::Builder::new()
        .name("fc_net".into())
        .spawn(move || network.run())?;
    Ok(device.into())
}

fn serve(listener: &UnixListener, requests: &Sender<Request>, mut wake: &UnixStream) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        match read_request(&stream) {
            Ok(request) => {
                if requests.send(request).is_err() {
                    return;
                }
                // When it is full, the thread is going to wake up anyway.
                let _ = wake.write(&[0]);
            }
            Err(error) => {
                let _ = stream.write_all(error.to_string().as_bytes());
            }
        }
    }
}

fn read_request(stream: &UnixStream) -> io::Result<Request> {
    // Clients send their request at once. The limit only keeps a stuck one from blocking others.
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut line = String::new();
    // One byte at a time, so that nothing after the line is lost.
    let mut reader = BufReader::with_capacity(1, stream);
    reader.read_line(&mut line)?;
    match line.trim_end().split_once(' ') {
        None if line == "nft\n" => {
            let mut commands = String::new();
            reader.read_to_string(&mut commands)?;
            Ok(Request::Rules(commands, stream.try_clone()?))
        }
        Some(("connect", port)) => {
            let port = port.parse().map_err(io::Error::other)?;
            Ok(Request::Connect(port, stream.try_clone()?))
        }
        _ => Err(io::Error::other("unknown request")),
    }
}
