// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: Apache-2.0

//! The `libc` crate for macOS, plus the names from Linux that Firecracker uses.

#![allow(non_camel_case_types, non_upper_case_globals, missing_docs)]

pub use libc::*;
pub use vmm_sys_util::eventfd::{EFD_NONBLOCK, EFD_SEMAPHORE};

/// Descriptors opened with it are closed on `exec` on Linux. Firecracker starts no programs.
pub const SOCK_CLOEXEC: c_int = 0;
pub const MAP_POPULATE: c_int = 0;
/// macOS has no such advice: it picks the page size.
pub const MADV_HUGEPAGE: c_int = MADV_NORMAL;
/// Frees pages of a file mapping on Linux. An invalid advice here.
pub const MADV_REMOVE: c_int = -1;
pub const MAP_HUGETLB: c_int = 0x40000;
pub const MAP_HUGE_SHIFT: c_int = 26;
pub const MAP_HUGE_2MB: c_int = 21 << MAP_HUGE_SHIFT;

/// Missing in `libc`. In memory that is compressed or swapped out.
pub const MINCORE_PAGED_OUT: c_int = 0x20;

/// The request type of `ioctl`.
pub type Ioctl = c_ulong;

// System calls that do not exist. Their callers check for macOS first.
pub const SYS_io_uring_setup: c_int = -1;
pub const SYS_io_uring_enter: c_int = -1;
pub const SYS_io_uring_register: c_int = -1;

/// Makes a hole in a file, the only thing Firecracker uses `fallocate` for. Only frees blocks that
/// lie in the range completely, and leaves the rest of the range as it is.
///
/// # Safety
///
/// Safe for any arguments. It is only unsafe to be like the function in `libc`.
pub unsafe fn fallocate(fd: c_int, _mode: c_int, offset: off_t, len: off_t) -> c_int {
    const BLOCK: off_t = 4096;
    let start = (offset + BLOCK - 1) / BLOCK * BLOCK;
    let end = (offset + len) / BLOCK * BLOCK;
    if start >= end {
        return 0;
    }
    let hole = fpunchhole_t {
        fp_flags: 0,
        reserved: 0,
        fp_offset: start,
        fp_length: end - start,
    };
    // SAFETY: passes a valid structure of the type that this command takes.
    unsafe { fcntl(fd, F_PUNCHHOLE, &hole) }
}
