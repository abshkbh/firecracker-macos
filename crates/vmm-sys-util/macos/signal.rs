// Copyright 2026 The firecracker-macos authors.
// SPDX-License-Identifier: BSD-3-Clause

//! Signal handling for macOS, which has no real-time signals. Firecracker uses one of them, to
//! interrupt a vCPU thread, and gets `SIGUSR1` instead.

use std::mem;
use std::os::unix::thread::JoinHandleExt;
use std::ptr::null_mut;
use std::thread::JoinHandle;

use libc::{c_int, c_void, pthread_kill, pthread_t, sigaction, sigfillset, siginfo_t, EINVAL};

use crate::errno;

/// Signal handler, as taken by `sigaction` with `SA_SIGINFO`.
pub type SignalHandler =
    extern "C" fn(num: c_int, info: *mut siginfo_t, _unused: *mut c_void) -> ();

/// Stand-in for the glibc function of this name.
#[no_mangle]
pub extern "C" fn __libc_current_sigrtmin() -> c_int {
    libc::SIGUSR1
}

/// Stand-in for the glibc function of this name.
#[no_mangle]
pub extern "C" fn __libc_current_sigrtmax() -> c_int {
    libc::SIGUSR2
}

/// Return the signal that stands for the first real-time signal.
#[allow(non_snake_case)]
pub fn SIGRTMIN() -> c_int {
    __libc_current_sigrtmin()
}

/// Return the signal that stands for the last real-time signal.
#[allow(non_snake_case)]
pub fn SIGRTMAX() -> c_int {
    __libc_current_sigrtmax()
}

/// Verify that a signal number is valid.
pub fn validate_signal_num(num: c_int) -> errno::Result<()> {
    if (libc::SIGHUP..=libc::SIGUSR2).contains(&num) {
        Ok(())
    } else {
        Err(errno::Error::new(EINVAL))
    }
}

/// Register the signal handler of signum.
pub fn register_signal_handler(num: c_int, handler: SignalHandler) -> errno::Result<()> {
    validate_signal_num(num)?;
    if libc::SIGKILL == num || libc::SIGSTOP == num {
        return Err(errno::Error::new(EINVAL));
    }

    // SAFETY: Safe, because this is a POD struct.
    let mut act: sigaction = unsafe { mem::zeroed() };
    act.sa_sigaction = handler as *const () as usize;
    act.sa_flags = libc::SA_SIGINFO;
    // SAFETY: The mask is valid, and so are the parameters of `sigaction`, whose return value is
    // checked.
    unsafe {
        if sigfillset(&mut act.sa_mask) < 0 || sigaction(num, &act, null_mut()) < 0 {
            return errno::errno_result();
        }
    }
    Ok(())
}

/// Trait for threads that can be signalled via `pthread_kill`.
///
/// # Safety
///
/// `pthread_handle` must return the handle of a thread that was not joined or detached.
pub unsafe trait Killable {
    /// Cast this killable thread as `pthread_t`.
    fn pthread_handle(&self) -> pthread_t;

    /// Send a signal to this killable thread.
    fn kill(&self, num: c_int) -> errno::Result<()> {
        validate_signal_num(num)?;
        // SAFETY: the handle is valid by the contract of this trait. A failure is the return
        // value of the function, not `errno`.
        match unsafe { pthread_kill(self.pthread_handle(), num) } {
            0 => Ok(()),
            err => Err(errno::Error::new(err)),
        }
    }
}

// SAFETY: a `JoinHandle` that still exists was not joined or detached.
unsafe impl<T> Killable for JoinHandle<T> {
    fn pthread_handle(&self) -> pthread_t {
        self.as_pthread_t()
    }
}
