// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: Apache-2.0

//! The interrupt controller, through KVM's device attributes.

use std::collections::BTreeMap;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::Arc;

use kvm_bindings::*;

use crate::hv::*;
use crate::vm::VmShared;
use crate::{Result, err};

/// The interrupt controller's configuration, and state that waits for the vCPUs to be created.
#[derive(Debug)]
pub struct GicState {
    /// The addresses of the distributor and the redistributors, by KVM's address type.
    pub bases: BTreeMap<u64, u64>,
    pub created: bool,
    /// The distributor registers of a snapshot, in the order to write them.
    pub restore: Vec<(u64, u32)>,
}

impl GicState {
    fn create(&mut self) -> Result<()> {
        let base = |kind: u32| self.bases.get(&u64::from(kind)).copied();
        let (Some(distributor), Some(redistributors)) = (
            base(KVM_VGIC_V3_ADDR_TYPE_DIST),
            base(KVM_VGIC_V3_ADDR_TYPE_REDIST),
        ) else {
            return err(libc::ENXIO);
        };
        // SAFETY: `config` is a valid configuration until it is released.
        unsafe {
            let config = hv_gic_config_create();
            let created = check(hv_gic_config_set_distributor_base(config, distributor))
                .and_then(|()| {
                    check(hv_gic_config_set_redistributor_base(
                        config,
                        redistributors,
                    ))
                })
                .and_then(|()| check(hv_gic_create(config)));
            release(config);
            created?;
        }
        self.created = true;
        Ok(())
    }

    /// Write the distributor registers of a snapshot, once all vCPUs exist.
    pub fn restore_distributor(&mut self) -> Result<()> {
        for (offset, value) in self.restore.drain(..) {
            set_distributor(offset, value)?;
        }
        Ok(())
    }
}

/// Registers that exist with KVM but not with the framework. They read as zero.
fn distributor_reg(offset: u64) -> Option<u16> {
    const STATUSR: u64 = 0x10;
    (offset != STATUSR).then_some(offset as u16)
}

/// `IROUTER` registers are 64 bits wide, but Firecracker reads and writes them in halves.
fn is_router(offset: u64) -> bool {
    (0x6000..0x8000).contains(&offset)
}

fn get_distributor(offset: u64) -> Result<u32> {
    let Some(mut reg) = distributor_reg(offset) else {
        return Ok(0);
    };
    let mut shift = 0;
    if is_router(offset) {
        shift = (offset % 8) * 8;
        reg &= !7;
    }
    let mut value = 0;
    // SAFETY: writes to a valid place.
    check(unsafe { hv_gic_get_distributor_reg(reg, &mut value) })?;
    Ok((value >> shift) as u32)
}

fn set_distributor(offset: u64, value: u32) -> Result<()> {
    let Some(reg) = distributor_reg(offset) else {
        return Ok(());
    };
    let mut value = u64::from(value);
    let mut reg = reg;
    if is_router(offset) {
        // The upper half has the affinity level 3, which no vCPU here uses.
        if offset % 8 != 0 {
            return Ok(());
        }
        reg &= !7;
        value &= 0xffff_ffff;
    }
    // SAFETY: no memory is passed.
    check(unsafe { hv_gic_set_distributor_reg(reg, value) })
}

#[derive(Debug)]
enum Device {
    Gic(Arc<VmShared>),
    /// Firecracker always asks for an ITS. The guest is not told about it.
    Its,
}

/// A device that KVM would emulate in the kernel.
#[derive(Debug)]
pub struct DeviceFd(Device);

/// There is no descriptor. See [`crate::VmFd`].
impl AsRawFd for DeviceFd {
    fn as_raw_fd(&self) -> RawFd {
        -1
    }
}

/// Only here for the `vfio-ioctls` crate, whose devices do not exist on macOS.
impl FromRawFd for DeviceFd {
    unsafe fn from_raw_fd(_fd: RawFd) -> Self {
        DeviceFd(Device::Its)
    }
}

impl DeviceFd {
    pub(crate) fn gic(vm: Arc<VmShared>) -> Self {
        DeviceFd(Device::Gic(vm))
    }

    pub(crate) fn its() -> Self {
        DeviceFd(Device::Its)
    }

    /// Succeeds always.
    pub fn has_device_attr(&self, _attr: &kvm_device_attr) -> Result<()> {
        Ok(())
    }

    /// Sets an attribute, whose value is at the address in `attr`.
    pub fn set_device_attr(&self, attr: &kvm_device_attr) -> Result<()> {
        let Device::Gic(vm) = &self.0 else {
            return Ok(());
        };
        let offset = attr.attr & 0xffff_ffff;
        // SAFETY (for the reads below): as with KVM, the caller passes the address of a value of
        // the size that the group has.
        match attr.group {
            KVM_DEV_ARM_VGIC_GRP_ADDR => {
                let base = unsafe { (attr.addr as *const u64).read_unaligned() };
                vm.gic.lock().unwrap().bases.insert(attr.attr, base);
            }
            KVM_DEV_ARM_VGIC_GRP_CTRL if attr.attr == KVM_DEV_ARM_VGIC_CTRL_INIT.into() => {
                vm.gic.lock().unwrap().create()?;
            }
            // The framework's number of interrupts is fixed, and larger than Firecracker's.
            KVM_DEV_ARM_VGIC_GRP_NR_IRQS | KVM_DEV_ARM_VGIC_GRP_CTRL => (),
            KVM_DEV_ARM_VGIC_GRP_DIST_REGS => {
                let value = unsafe { (attr.addr as *const u32).read_unaligned() };
                vm.gic.lock().unwrap().restore.push((offset, value));
            }
            KVM_DEV_ARM_VGIC_GRP_REDIST_REGS => {
                let value = unsafe { (attr.addr as *const u32).read_unaligned() };
                vm.vcpu_with_affinity(attr.attr >> 32)?
                    .set_redistributor(offset as u32, value);
            }
            KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS => {
                let value = unsafe { (attr.addr as *const u64).read_unaligned() };
                vm.vcpu_with_affinity(attr.attr >> 32)?
                    .set_icc(offset as u16, value);
            }
            _ => return err(libc::ENXIO),
        }
        Ok(())
    }

    /// Reads an attribute into the address in `attr`.
    ///
    /// # Safety
    ///
    /// The address must be of a value of the size that the attribute has.
    pub unsafe fn get_device_attr(&self, attr: &mut kvm_device_attr) -> Result<()> {
        let offset = attr.attr & 0xffff_ffff;
        let Device::Gic(vm) = &self.0 else {
            // SAFETY: all registers of an ITS are 64 bits wide.
            unsafe { (attr.addr as *mut u64).write_unaligned(0) };
            return Ok(());
        };
        // SAFETY: by the contract of this function.
        match attr.group {
            KVM_DEV_ARM_VGIC_GRP_DIST_REGS => {
                let gic = vm.gic.lock().unwrap();
                // A snapshot that was loaded but never resumed is still waiting to be restored.
                let waiting = gic.restore.iter().find(|(reg, _)| *reg == offset);
                let value = match waiting {
                    Some((_, value)) => *value,
                    None => get_distributor(offset)?,
                };
                unsafe { (attr.addr as *mut u32).write_unaligned(value) };
            }
            KVM_DEV_ARM_VGIC_GRP_REDIST_REGS => {
                let vcpu = vm.vcpu_with_affinity(attr.attr >> 32)?;
                let value = vcpu.get_redistributor(offset as u32);
                unsafe { (attr.addr as *mut u32).write_unaligned(value) };
            }
            KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS => {
                let vcpu = vm.vcpu_with_affinity(attr.attr >> 32)?;
                let value = vcpu.get_icc(offset as u16);
                unsafe { (attr.addr as *mut u64).write_unaligned(value) };
            }
            _ => return err(libc::ENXIO),
        }
        Ok(())
    }
}
