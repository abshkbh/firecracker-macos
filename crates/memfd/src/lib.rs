// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: Apache-2.0

//! The part of the `memfd` API that Firecracker uses, on POSIX shared memory that has no name.
//! Seals, which guard a memfd against other processes, are not supported and do nothing.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::FromRawFd;
use std::sync::atomic::{AtomicU32, Ordering};

/// Error type of this crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The shared memory could not be created.
    #[error("memfd create error: {0}")]
    Create(#[from] io::Error),
}

/// A kind of seal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileSeal {
    /// No more seals can be added.
    SealSeal,
    /// The file cannot shrink.
    SealShrink,
    /// The file cannot grow.
    SealGrow,
}

/// A set of seals.
pub type SealsHashSet = HashSet<FileSeal>;

/// The sizes of huge pages.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy)]
pub enum HugetlbSize {
    /// 2 MiB.
    Huge2MB,
}

/// Options for creating shared memory.
#[derive(Debug, Default, Clone)]
pub struct MemfdOptions {
    huge: bool,
}

impl MemfdOptions {
    /// Default options.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ignored.
    pub fn allow_sealing(self, _value: bool) -> Self {
        self
    }

    /// Asking for huge pages makes `create` fail.
    pub fn hugetlb(mut self, size: Option<HugetlbSize>) -> Self {
        self.huge = size.is_some();
        self
    }

    /// Creates the shared memory. The name is not kept.
    pub fn create<T: AsRef<str>>(&self, _name: T) -> Result<Memfd, Error> {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        if self.huge {
            return Err(io::Error::from_raw_os_error(libc::ENOTSUP).into());
        }
        let count = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = CString::new(format!("/fc-{}-{count}", std::process::id())).unwrap();
        // SAFETY: `name` is a valid string, and the descriptor is checked before it is owned.
        let file = unsafe {
            let fd = libc::shm_open(name.as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_EXCL, 0o600);
            if fd < 0 {
                return Err(io::Error::last_os_error().into());
            }
            libc::shm_unlink(name.as_ptr());
            File::from_raw_fd(fd)
        };
        Ok(Memfd { file })
    }
}

/// Shared memory.
#[derive(Debug)]
pub struct Memfd {
    file: File,
}

impl Memfd {
    /// Returns the descriptor as a file. Unlike a real file, it can only be resized once, and
    /// must be mapped rather than read.
    pub fn as_file(&self) -> &File {
        &self.file
    }

    /// Returns the descriptor as a file.
    pub fn into_file(self) -> File {
        self.file
    }

    /// Does nothing.
    pub fn add_seal(&self, _seal: FileSeal) -> Result<(), Error> {
        Ok(())
    }

    /// Does nothing.
    pub fn add_seals<'a>(&self, _seals: impl IntoIterator<Item = &'a FileSeal>) -> Result<(), Error> {
        Ok(())
    }
}
