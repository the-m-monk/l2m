use super::{super::memory, write};
use nix::libc;
use std::mem::size_of;

#[repr(C)]
#[derive(Clone, Copy)]
struct Timespec {
    seconds: i64,
    nanoseconds: i64,
}

const _: () = assert!(size_of::<Timespec>() == 16);

pub(super) fn handle(arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [clock, buffer, ..] = arguments;
    let clock = match clock as u32 as i32 {
        0 => libc::CLOCK_REALTIME,
        2 => libc::CLOCK_PROCESS_CPUTIME_ID,
        3 => libc::CLOCK_THREAD_CPUTIME_ID,
        _ => return Err("clock_gettime: unsupported Linux clock ID"),
    };
    let Ok(address) = usize::try_from(buffer) else {
        return Ok((-14_i64) as u64);
    };
    if !memory::check_guest_range(address, size_of::<Timespec>(), libc::PROT_WRITE) {
        return Ok((-14_i64) as u64);
    }
    let mut native: libc::timespec = unsafe { std::mem::zeroed() };
    let result = unsafe { libc::clock_gettime(clock, &mut native) };
    if result != 0 {
        return write::native_result(
            result as libc::ssize_t,
            "clock_gettime: unrecognised Darwin errno",
        );
    }
    let guest = Timespec {
        seconds: native.tv_sec,
        nanoseconds: native.tv_nsec,
    };
    unsafe { std::ptr::write_unaligned(address as *mut Timespec, guest) };
    Ok(0)
}
