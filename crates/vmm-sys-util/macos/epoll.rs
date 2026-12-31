// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: BSD-3-Clause

//! `epoll(7)` for macOS, on `kqueue(2)`.

use std::collections::HashMap;
use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use bitflags::bitflags;

/// Wrapper over `EPOLL_CTL_*` operations that can be performed on a file descriptor.
#[derive(Debug)]
#[repr(i32)]
pub enum ControlOperation {
    /// Add a file descriptor to the interest list.
    Add = 1,
    /// Remove a file descriptor from the interest list.
    Delete = 2,
    /// Change the settings associated with a file descriptor.
    Modify = 3,
}

bitflags! {
    /// The type of events we can monitor a file descriptor for, with Linux's values.
    pub struct EventSet: u32 {
        /// The associated file descriptor is available for read operations.
        const IN = 0x1;
        /// There is an urgent condition on the file descriptor. Never reported.
        const PRIORITY = 0x2;
        /// The associated file descriptor is available for write operations.
        const OUT = 0x4;
        /// Error condition happened on the associated file descriptor.
        const ERROR = 0x8;
        /// Hang up happened on the associated file descriptor.
        const HANG_UP = 0x10;
        /// Stream socket peer closed connection, or shut down writing half of connection.
        const READ_HANG_UP = 0x2000;
        /// Sets an exclusive wakeup mode. Ignored.
        const EXCLUSIVE = 1 << 28;
        /// Prevents suspend. Ignored.
        const WAKE_UP = 1 << 29;
        /// Sets the one-shot behavior for the associated file descriptor.
        const ONE_SHOT = 1 << 30;
        /// Sets the Edge Triggered behavior for the associated file descriptor.
        const EDGE_TRIGGERED = 1 << 31;
    }
}

/// An event reported for a file descriptor, or the settings to watch it with.
#[derive(Clone, Copy, Debug, Default)]
pub struct EpollEvent {
    events: u32,
    data: u64,
}

impl EpollEvent {
    /// Create a new event.
    pub fn new(events: EventSet, data: u64) -> Self {
        EpollEvent {
            events: events.bits(),
            data,
        }
    }

    /// Returns the raw event bits.
    pub fn events(&self) -> u32 {
        self.events
    }

    /// Returns the event set.
    pub fn event_set(&self) -> EventSet {
        EventSet::from_bits(self.events).unwrap()
    }

    /// Returns the data attached to the event.
    pub fn data(&self) -> u64 {
        self.data
    }

    /// Returns the data attached to the event, as a file descriptor.
    pub fn fd(&self) -> RawFd {
        self.data as i32
    }
}

/// Wrapper over a kqueue that behaves like an epoll instance.
#[derive(Debug)]
pub struct Epoll {
    kqueue: OwnedFd,
    // Closing a descriptor removes its filters from the kqueue but not from here. epoll forgets
    // the descriptor too, so `ctl` treats an entry whose filters are gone as absent.
    interest: Mutex<HashMap<RawFd, EpollEvent>>,
}

fn kevent(ident: RawFd, filter: i16, flags: u16) -> libc::kevent {
    libc::kevent {
        ident: ident as usize,
        filter,
        flags,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    }
}

impl Epoll {
    /// Create a new epoll instance.
    pub fn new() -> io::Result<Self> {
        // SAFETY: no arguments, and the result is checked before it is owned.
        let kqueue = unsafe { libc::kqueue() };
        if kqueue < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `kqueue` was just opened, and nothing else owns it.
        let kqueue = unsafe {
            libc::fcntl(kqueue, libc::F_SETFD, libc::FD_CLOEXEC);
            OwnedFd::from_raw_fd(kqueue)
        };
        Ok(Epoll {
            kqueue,
            interest: Mutex::new(HashMap::new()),
        })
    }

    fn change(&self, change: libc::kevent) -> io::Result<()> {
        // SAFETY: passes one valid change and no room for events.
        let ret = unsafe {
            libc::kevent(
                self.kqueue.as_raw_fd(),
                &change,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Add, modify or remove a file descriptor in the interest list.
    pub fn ctl(&self, operation: ControlOperation, fd: RawFd, event: EpollEvent) -> io::Result<()> {
        let mut interest = self.interest.lock().unwrap();
        let known = interest.get(&fd).copied();
        let watched = known.is_some_and(|known| self.is_watched(fd, &known));
        // The filters of a descriptor are always both present, and disabled when not wanted. So
        // deleting them also tells whether the descriptor was closed since it was added.
        let remove = || -> io::Result<()> {
            let read = self.change(kevent(fd, libc::EVFILT_READ, libc::EV_DELETE));
            let write = self.change(kevent(fd, libc::EVFILT_WRITE, libc::EV_DELETE));
            read.or(write)
        };
        match operation {
            ControlOperation::Delete => {
                if interest.remove(&fd).is_none() || !watched {
                    return Err(io::Error::from_raw_os_error(libc::ENOENT));
                }
                return remove();
            }
            ControlOperation::Add if watched => {
                return Err(io::Error::from_raw_os_error(libc::EEXIST));
            }
            ControlOperation::Modify if !watched => {
                return Err(io::Error::from_raw_os_error(libc::ENOENT));
            }
            _ => (),
        }

        let events = event.event_set();
        let mode = if events.contains(EventSet::EDGE_TRIGGERED) {
            libc::EV_CLEAR
        } else {
            0
        };
        // Adding a filter again does not take EV_CLEAR off it.
        if watched {
            let _ = remove();
        }
        for (filter, wanted) in [
            (
                libc::EVFILT_READ,
                events.intersects(EventSet::IN | EventSet::READ_HANG_UP),
            ),
            (libc::EVFILT_WRITE, events.contains(EventSet::OUT)),
        ] {
            let state = if wanted {
                libc::EV_ENABLE
            } else {
                libc::EV_DISABLE
            };
            let added = self.change(kevent(fd, filter, libc::EV_ADD | state | mode));
            // Some descriptors, such as kqueues, cannot be watched for writes at all.
            if let (Err(err), true) = (added, wanted) {
                let _ = remove();
                interest.remove(&fd);
                return Err(err);
            }
        }
        interest.insert(fd, event);
        Ok(())
    }

    /// Whether `fd` still has its filters, which closing it removes.
    fn is_watched(&self, fd: RawFd, watched: &EpollEvent) -> bool {
        let state = if watched
            .event_set()
            .intersects(EventSet::IN | EventSet::READ_HANG_UP)
        {
            libc::EV_ENABLE
        } else {
            libc::EV_DISABLE
        };
        self.change(kevent(fd, libc::EVFILT_READ, state)).is_ok()
    }

    /// Wait for events, for at most `timeout` milliseconds, or forever if it is negative.
    pub fn wait(&self, timeout: i32, events: &mut [EpollEvent]) -> io::Result<usize> {
        let deadline =
            (timeout >= 0).then(|| Instant::now() + Duration::from_millis(timeout as u64));
        // One descriptor can report two filters, which epoll reports as one event.
        let mut ready = vec![kevent(0, 0, 0); events.len()];
        loop {
            let timeout = deadline.map(|deadline| {
                let left = deadline.saturating_duration_since(Instant::now());
                libc::timespec {
                    tv_sec: left.as_secs() as i64,
                    tv_nsec: i64::from(left.subsec_nanos()),
                }
            });
            // SAFETY: `ready` has room for the events asked for, and `timeout` outlives the call.
            let count = unsafe {
                libc::kevent(
                    self.kqueue.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    ready.as_mut_ptr(),
                    ready.len() as i32,
                    timeout
                        .as_ref()
                        .map_or(std::ptr::null(), |timeout| timeout as *const _),
                )
            };
            if count < 0 {
                return Err(io::Error::last_os_error());
            }
            let filled = self.translate(&ready[..count as usize], events);
            if filled > 0 || deadline.map_or(false, |deadline| Instant::now() >= deadline) {
                return Ok(filled);
            }
        }
    }

    fn translate(&self, ready: &[libc::kevent], events: &mut [EpollEvent]) -> usize {
        let interest = self.interest.lock().unwrap();
        let mut filled: Vec<RawFd> = Vec::with_capacity(ready.len());
        for event in ready {
            let fd = event.ident as RawFd;
            let Some(watched) = interest.get(&fd) else {
                continue;
            };
            let eof = event.flags & libc::EV_EOF != 0;
            let mut set = if event.filter == libc::EVFILT_READ {
                // Reading at the end of file returns zero at once, which epoll reports as IN.
                if eof {
                    EventSet::IN | EventSet::READ_HANG_UP
                } else {
                    EventSet::IN
                }
            } else if eof {
                // Nobody will read what we write: the connection is closed in both directions.
                EventSet::OUT | EventSet::HANG_UP
            } else {
                EventSet::OUT
            };
            if eof && event.fflags != 0 {
                set |= EventSet::ERROR;
            }
            set &= watched.event_set() | EventSet::HANG_UP | EventSet::ERROR;
            if set.is_empty() {
                continue;
            }
            if watched.event_set().contains(EventSet::ONE_SHOT) {
                let _ = self.change(kevent(fd, libc::EVFILT_READ, libc::EV_DISABLE));
                let _ = self.change(kevent(fd, libc::EVFILT_WRITE, libc::EV_DISABLE));
            }
            match filled.iter().position(|&other| other == fd) {
                Some(index) => events[index].events |= set.bits(),
                None => {
                    events[filled.len()] = EpollEvent::new(set, watched.data());
                    filled.push(fd);
                }
            }
        }
        filled.len()
    }
}

impl AsRawFd for Epoll {
    fn as_raw_fd(&self) -> RawFd {
        self.kqueue.as_raw_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eventfd::{EventFd, EFD_NONBLOCK};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    fn wait(epoll: &Epoll) -> Vec<(EventSet, u64)> {
        let mut events = [EpollEvent::default(); 8];
        let count = epoll.wait(20, &mut events).unwrap();
        events[..count]
            .iter()
            .map(|event| (event.event_set(), event.data()))
            .collect()
    }

    #[test]
    fn levels_edges_and_modes() {
        let epoll = Epoll::new().unwrap();
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let both = EventSet::IN | EventSet::OUT;
        let fd = a.as_raw_fd();
        let add = |events| epoll.ctl(ControlOperation::Add, fd, EpollEvent::new(events, 9));
        add(both).unwrap();
        assert_eq!(add(both).unwrap_err().raw_os_error(), Some(libc::EEXIST));
        assert_eq!(wait(&epoll), [(EventSet::OUT, 9)]);
        b.write_all(b"x").unwrap();
        assert_eq!(wait(&epoll), [(both, 9)]);

        // Level-triggered events repeat, edge-triggered ones do not.
        let modify = |events| {
            epoll
                .ctl(ControlOperation::Modify, a.as_raw_fd(), EpollEvent::new(events, 9))
                .unwrap()
        };
        modify(EventSet::IN);
        assert_eq!(wait(&epoll), [(EventSet::IN, 9)]);
        assert_eq!(wait(&epoll), [(EventSet::IN, 9)]);
        modify(EventSet::IN | EventSet::EDGE_TRIGGERED);
        assert_eq!(wait(&epoll), [(EventSet::IN, 9)]);
        assert_eq!(wait(&epoll), []);
        modify(EventSet::IN);
        (&a).read_exact(&mut [0]).unwrap();
        assert_eq!(wait(&epoll), []);

        drop(b);
        assert_eq!(wait(&epoll), [(EventSet::IN, 9)]);
        epoll
            .ctl(ControlOperation::Delete, a.as_raw_fd(), EpollEvent::default())
            .unwrap();
        assert_eq!(wait(&epoll), []);
        a.flush().unwrap();
    }

    #[test]
    fn nested_and_closed_descriptors() {
        let inner = Epoll::new().unwrap();
        let outer = Epoll::new().unwrap();
        let evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let fd = evt.as_raw_fd();
        let event = EpollEvent::new(EventSet::IN, 1);
        inner.ctl(ControlOperation::Add, fd, event).unwrap();
        outer
            .ctl(ControlOperation::Add, inner.as_raw_fd(), event)
            .unwrap();
        assert_eq!(wait(&outer), []);
        evt.write(1).unwrap();
        assert_eq!(wait(&outer).len(), 1);
        assert_eq!(wait(&inner).len(), 1);
        evt.read().unwrap();
        // The outer kqueue only notices once the inner one looked for events and found none.
        assert_eq!(wait(&inner), []);
        assert_eq!(wait(&outer), []);

        // A new descriptor with the number of a closed one can be added again.
        let new = EventFd::new(EFD_NONBLOCK).unwrap();
        // SAFETY: closes the descriptor of `evt` and puts another one in its place.
        assert_eq!(unsafe { libc::dup2(new.as_raw_fd(), fd) }, fd);
        let modified = inner.ctl(ControlOperation::Modify, fd, event);
        assert_eq!(modified.unwrap_err().raw_os_error(), Some(libc::ENOENT));
        inner.ctl(ControlOperation::Add, fd, event).unwrap();
        new.write(1).unwrap();
        assert_eq!(wait(&inner).len(), 1);
    }
}
