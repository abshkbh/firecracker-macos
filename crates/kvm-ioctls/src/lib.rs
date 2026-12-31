// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: Apache-2.0

//! The part of the `kvm-ioctls` API that Firecracker uses on aarch64, on top of Apple's
//! Hypervisor.framework instead of `/dev/kvm`. Firecracker itself does not know the difference.
//!
//! What KVM does in the kernel is done here: PSCI, starting and stopping vCPUs, notifying an
//! eventfd on a guest write (ioeventfd), raising an interrupt when an eventfd is written (irqfd),
//! and tracking dirty pages. The interrupt controller and the timer are the framework's own.
//!
//! The framework allows one VM per process, and a vCPU can only be used by the thread that
//! created it. So the framework's vCPU is created when its thread first runs it, and registers
//! that are set before that are kept until then.

#![allow(non_upper_case_globals)]

#![allow(clippy::undocumented_unsafe_blocks, clippy::missing_errors_doc)]

mod cap;
mod device;
mod hv;
mod memory;
mod vcpu;
mod vm;

pub use cap::Cap;
pub use device::DeviceFd;
pub use kvm_bindings::kvm_debug_exit_arch;
pub use vcpu::{KvmRun, VcpuExit, VcpuFd};
pub use vm::{IoEventAddress, Kvm, NoDatamatch, VmFd, discard_guest_memory};
pub use vmm_sys_util::errno::Error;

/// Result type of the functions in this crate.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn err<T>(errno: i32) -> Result<T> {
    Err(Error::new(errno))
}
