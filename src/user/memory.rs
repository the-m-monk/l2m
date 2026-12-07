use nix::libc;

pub(super) const GUEST_TAG: u32 = 255;
pub(super) const TAG_FLAGS: i32 = (GUEST_TAG << 24) as i32;

pub(super) fn protection(value: u64) -> Option<i32> {
    if value & !3 != 0 {
        return None;
    }
    let mut native = libc::PROT_NONE;
    if value & 1 != 0 {
        native |= libc::PROT_READ;
    }
    if value & 2 != 0 {
        native |= libc::PROT_WRITE;
    }
    Some(native)
}

pub(super) fn last_error() -> Result<u64, &'static str> {
    let error = match unsafe { *libc::__error() } {
        libc::EPERM => 1,
        libc::EINTR => 4,
        libc::ENXIO => 6,
        libc::EBADF => 9,
        libc::EAGAIN => 11,
        libc::ENOMEM => 12,
        libc::EACCES => 13,
        libc::EFAULT => 14,
        libc::ENODEV => 19,
        libc::EINVAL => 22,
        libc::EMFILE => 24,
        libc::EOVERFLOW => 75,
        libc::ENOTSUP => 95,
        _ => return Err("Unrecognised Darwin memory syscall errno"),
    };
    Ok((-i64::from(error)) as u64)
}
