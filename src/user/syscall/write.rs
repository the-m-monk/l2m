use super::{super::memory, State};
use nix::libc;

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [fd, buffer, length, ..] = arguments;
    let fd = fd as libc::c_int;
    let Ok(buffer) = usize::try_from(buffer) else {
        return Ok((-14_i64) as u64);
    };
    let length = usize::try_from(length)
        .map_err(|_| "write: count exceeds the native pointer size")?
        .min((i32::MAX as usize) & !(state.page_size - 1));
    if !memory::check_guest_range(buffer, length, libc::PROT_READ) {
        return Ok((-14_i64) as u64);
    }
    let result = unsafe { libc::write(fd, buffer as *const libc::c_void, length) };
    native_result(result, "write: unrecognised Darwin errno")
}

pub(super) fn native_result(
    result: libc::ssize_t,
    unknown: &'static str,
) -> Result<u64, &'static str> {
    if result >= 0 {
        return Ok(result as u64);
    }
    let error = match unsafe { *libc::__error() } {
        libc::EPERM => 1,
        libc::EINTR => 4,
        libc::EIO => 5,
        libc::ENXIO => 6,
        libc::EBADF => 9,
        libc::EAGAIN => 11,
        libc::ENOMEM => 12,
        libc::EACCES => 13,
        libc::EFAULT => 14,
        libc::ENODEV => 19,
        libc::EISDIR => 21,
        libc::EINVAL => 22,
        libc::EFBIG => 27,
        libc::ENOSPC => 28,
        libc::EROFS => 30,
        libc::EPIPE => 32,
        libc::EOVERFLOW => 75,
        libc::EDESTADDRREQ => 89,
        libc::ENOTSUP => 95,
        libc::ENETDOWN => 100,
        libc::ENETUNREACH => 101,
        libc::ECONNRESET => 104,
        libc::ENOBUFS => 105,
        libc::ENOTCONN => 107,
        libc::ETIMEDOUT => 110,
        libc::ECONNREFUSED => 111,
        libc::EDQUOT => 122,
        _ => return Err(unknown),
    };
    Ok((-i64::from(error)) as u64)
}
