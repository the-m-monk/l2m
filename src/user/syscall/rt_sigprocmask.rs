use super::{super::memory, State};
use nix::libc;
use std::sync::atomic::Ordering;

const SIGSET_SIZE: usize = 8;
const SIG_BLOCK: i32 = 0;
const SIG_UNBLOCK: i32 = 1;
const SIG_SETMASK: i32 = 2;
const SIGKILL: u32 = 9;
const SIGSTOP: u32 = 19;
const UNBLOCKABLE: u64 = (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1));
const LINUX_EINVAL: u64 = (-22_i64) as u64;
const LINUX_EFAULT: u64 = (-14_i64) as u64;

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> u64 {
    let [how, set, oldset, size, ..] = arguments;
    if size != SIGSET_SIZE as u64 {
        return LINUX_EINVAL;
    }
    let old = state.signals.mask.load(Ordering::Relaxed);
    if set != 0 {
        let Ok(set) = usize::try_from(set) else {
            return LINUX_EFAULT;
        };
        if !memory::check_guest_range(set, SIGSET_SIZE, libc::PROT_READ) {
            return LINUX_EFAULT;
        }
        let set = unsafe { std::ptr::read_unaligned(set as *const u64) } & !UNBLOCKABLE;
        let new = match how as u32 as i32 {
            SIG_BLOCK => old | set,
            SIG_UNBLOCK => old & !set,
            SIG_SETMASK => set,
            _ => return LINUX_EINVAL,
        };
        state.signals.mask.store(new, Ordering::Relaxed);
    }
    if oldset != 0 {
        let Ok(oldset) = usize::try_from(oldset) else {
            return LINUX_EFAULT;
        };
        if !memory::check_guest_range(oldset, SIGSET_SIZE, libc::PROT_WRITE) {
            return LINUX_EFAULT;
        }
        unsafe { std::ptr::write_unaligned(oldset as *mut u64, old) };
    }
    0
}
