// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: Apache-2.0

//! The part of the `userfaultfd` API that Firecracker uses. macOS has nothing like it, so creating
//! one fails, and snapshots can only be loaded from a file.

use std::ffi::c_void;
use std::os::fd::{AsRawFd, RawFd};

/// Error type of this crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The only error.
    #[error("userfaultfd is not available on macOS")]
    Unsupported,
}

bitflags::bitflags! {
    /// Features to ask for.
    #[derive(Debug, Clone, Copy)]
    pub struct FeatureFlags: u64 {
        /// Report removed memory.
        const EVENT_REMOVE = 1 << 3;
    }
}

/// A userfaultfd, which cannot exist.
#[derive(Debug)]
pub enum Uffd {}

impl Uffd {
    /// Never called.
    pub fn register(&self, _start: *mut c_void, _len: usize) -> Result<(), Error> {
        match *self {}
    }
}

impl AsRawFd for Uffd {
    fn as_raw_fd(&self) -> RawFd {
        match *self {}
    }
}

/// Builder of a userfaultfd.
#[derive(Debug, Default)]
pub struct UffdBuilder;

impl UffdBuilder {
    /// Creates a new builder.
    pub fn new() -> Self {
        UffdBuilder
    }

    /// Ignored.
    pub fn require_features(&mut self, _features: FeatureFlags) -> &mut Self {
        self
    }

    /// Ignored.
    pub fn close_on_exec(&mut self, _close_on_exec: bool) -> &mut Self {
        self
    }

    /// Ignored.
    pub fn non_blocking(&mut self, _non_blocking: bool) -> &mut Self {
        self
    }

    /// Ignored.
    pub fn user_mode_only(&mut self, _user_mode_only: bool) -> &mut Self {
        self
    }

    /// Always fails.
    pub fn create(&self) -> Result<Uffd, Error> {
        Err(Error::Unsupported)
    }
}
