// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: BSD-3-Clause

//! macOS versions of the Linux-only modules Firecracker uses, with the same API.

pub mod epoll;
pub mod eventfd;
#[path = "../linux/ioctl.rs"]
#[macro_use]
pub mod ioctl;
pub mod signal;
