// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: Apache-2.0

//! The parts of Hypervisor.framework used here. See `<Hypervisor/Hypervisor.h>`.

use std::arch::asm;
use std::ffi::c_void;

use vmm_sys_util::errno;

pub type HvReturn = i32;

pub const HV_MEMORY_READ: u64 = 1;
pub const HV_MEMORY_WRITE: u64 = 2;
pub const HV_MEMORY_EXEC: u64 = 4;

pub const HV_EXIT_REASON_CANCELED: u32 = 0;
pub const HV_EXIT_REASON_EXCEPTION: u32 = 1;
pub const HV_EXIT_REASON_VTIMER_ACTIVATED: u32 = 2;

pub const HV_REG_X0: u32 = 0;
pub const HV_REG_PC: u32 = 31;
pub const HV_REG_FPCR: u32 = 32;
pub const HV_REG_FPSR: u32 = 33;
pub const HV_REG_CPSR: u32 = 34;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VcpuExitException {
    pub syndrome: u64,
    pub virtual_address: u64,
    pub physical_address: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct HvVcpuExit {
    pub reason: u32,
    pub exception: VcpuExitException,
}

#[link(name = "Hypervisor", kind = "framework")]
unsafe extern "C" {
    pub fn hv_vm_config_create() -> *mut c_void;
    pub fn hv_vm_config_get_max_ipa_size(bits: *mut u32) -> HvReturn;
    pub fn hv_vm_config_set_ipa_size(config: *mut c_void, bits: u32) -> HvReturn;
    pub fn hv_vm_create(config: *mut c_void) -> HvReturn;
    pub fn hv_vm_destroy() -> HvReturn;
    pub fn hv_vm_get_max_vcpu_count(count: *mut u32) -> HvReturn;
    pub fn hv_vm_map(addr: *mut c_void, ipa: u64, size: usize, flags: u64) -> HvReturn;
    pub fn hv_vm_unmap(ipa: u64, size: usize) -> HvReturn;
    pub fn hv_vm_protect(ipa: u64, size: usize, flags: u64) -> HvReturn;

    pub fn hv_vcpu_create(
        vcpu: *mut u64,
        exit: *mut *const HvVcpuExit,
        config: *mut c_void,
    ) -> HvReturn;
    pub fn hv_vcpu_destroy(vcpu: u64) -> HvReturn;
    pub fn hv_vcpu_run(vcpu: u64) -> HvReturn;
    pub fn hv_vcpus_exit(vcpus: *const u64, count: u32) -> HvReturn;
    pub fn hv_vcpu_get_reg(vcpu: u64, reg: u32, value: *mut u64) -> HvReturn;
    pub fn hv_vcpu_set_reg(vcpu: u64, reg: u32, value: u64) -> HvReturn;
    pub fn hv_vcpu_get_sys_reg(vcpu: u64, reg: u16, value: *mut u64) -> HvReturn;
    pub fn hv_vcpu_set_sys_reg(vcpu: u64, reg: u16, value: u64) -> HvReturn;
    pub fn hv_vcpu_get_simd_fp_reg(vcpu: u64, reg: u32, value: *mut u128) -> HvReturn;
    fn hv_vcpu_set_simd_fp_reg();
    pub fn hv_vcpu_set_vtimer_mask(vcpu: u64, masked: bool) -> HvReturn;
    pub fn hv_vcpu_set_vtimer_offset(vcpu: u64, offset: u64) -> HvReturn;

    pub fn hv_gic_config_create() -> *mut c_void;
    pub fn hv_gic_config_set_distributor_base(config: *mut c_void, base: u64) -> HvReturn;
    pub fn hv_gic_config_set_redistributor_base(config: *mut c_void, base: u64) -> HvReturn;
    pub fn hv_gic_create(config: *mut c_void) -> HvReturn;
    pub fn hv_gic_set_spi(intid: u32, level: bool) -> HvReturn;
    pub fn hv_gic_get_distributor_reg(reg: u16, value: *mut u64) -> HvReturn;
    pub fn hv_gic_set_distributor_reg(reg: u16, value: u64) -> HvReturn;
    pub fn hv_gic_get_redistributor_reg(vcpu: u64, reg: u32, value: *mut u64) -> HvReturn;
    pub fn hv_gic_set_redistributor_reg(vcpu: u64, reg: u32, value: u64) -> HvReturn;
    pub fn hv_gic_get_icc_reg(vcpu: u64, reg: u16, value: *mut u64) -> HvReturn;
    pub fn hv_gic_set_icc_reg(vcpu: u64, reg: u16, value: u64) -> HvReturn;
}

unsafe extern "C" {
    pub safe fn mach_absolute_time() -> u64;
    fn os_release(object: *mut c_void);
}

/// Turn a result of Hypervisor.framework into the errno KVM would use.
pub fn check(ret: HvReturn) -> Result<(), errno::Error> {
    let err = match ret as u32 {
        0 => return Ok(()),
        0xfae9_4002 => libc::EBUSY,
        0xfae9_4003 => libc::EINVAL,
        0xfae9_4005 => libc::ENOMEM,
        0xfae9_4006 => libc::ENODEV,
        // The binary is not signed with the com.apple.security.hypervisor entitlement.
        0xfae9_4007 => libc::EACCES,
        0xfae9_4008 => libc::EFAULT,
        0xfae9_400f => libc::ENOTSUP,
        _ => libc::EIO,
    };
    Err(errno::Error::new(err))
}

/// Release an object that a `*_create` function of the framework returned.
///
/// # Safety
///
/// `object` must be such an object, and must not be used again.
pub unsafe fn release(object: *mut c_void) {
    // SAFETY: by the contract of this function.
    unsafe { os_release(object) }
}

/// Call `hv_vcpu_set_simd_fp_reg(hv_vcpu_t, hv_simd_fp_reg_t, simd_uchar16)`. Rust cannot declare
/// a function that takes a vector by value.
///
/// # Safety
///
/// Must be called by the thread that created the vCPU.
pub unsafe fn set_simd_fp_reg(vcpu: u64, reg: u32, value: u128) -> HvReturn {
    let ret: u64;
    // SAFETY: follows the C calling convention, in which the vector is passed in v0.
    unsafe {
        asm!(
            "ldr q0, [{value}]",
            "bl {function}",
            value = in(reg) &value,
            function = sym hv_vcpu_set_simd_fp_reg,
            inlateout("x0") vcpu => ret,
            in("x1") u64::from(reg),
            clobber_abi("C"),
        );
    }
    ret as HvReturn
}
