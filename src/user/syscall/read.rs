use super::{
    super::{memory, signals},
    State, write,
};
use nix::libc;
use std::sync::atomic::Ordering;

const UNKNOWN_ERROR: &str = "read: unrecognised Darwin errno";

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [fd, buffer, length, ..] = arguments;
    let fd = fd as libc::c_int;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return write::native_result(-1, UNKNOWN_ERROR);
    }
    if flags & libc::O_ACCMODE == libc::O_WRONLY {
        return Ok((-9_i64) as u64);
    }
    let Ok(buffer) = usize::try_from(buffer) else {
        return Ok((-14_i64) as u64);
    };
    let length = usize::try_from(length)
        .map_err(|_| "read: count exceeds the native pointer size")?
        .min((i32::MAX as usize) & !(state.page_size - 1));
    if !memory::check_guest_range(buffer, length, libc::PROT_WRITE) {
        return Ok((-14_i64) as u64);
    }
    signals::with_native_mask(state.signals.mask.load(Ordering::Relaxed), || {
        let result = unsafe { libc::read(fd, buffer as *mut libc::c_void, length) };
        if result == 0 && length != 0 && unsafe { libc::isatty(fd) } != 0 {
            let mut path = [0_u8; 1024];
            if unsafe { libc::fcntl(fd, libc::F_GETPATH, path.as_mut_ptr()) } >= 0
                && path.starts_with(b"/dev/ptmx\0")
            {
                return Ok((-5_i64) as u64);
            }
        }
        write::native_result(result, UNKNOWN_ERROR)
    })?
}
