use nix::libc;

const F_DUPFD_CLOEXEC: u32 = 1030;

pub(super) fn handle(arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [fd, command, argument, ..] = arguments;
    if command as u32 != F_DUPFD_CLOEXEC {
        return Err("fcntl: unsupported Linux command");
    }
    let minimum = libc::c_int::try_from(argument).unwrap_or(-1);
    let result = unsafe { libc::fcntl(fd as libc::c_int, libc::F_DUPFD_CLOEXEC, minimum) };
    if result >= 0 {
        return Ok(result as u64);
    }
    let error = match unsafe { *libc::__error() } {
        libc::EPERM => 1,
        libc::EINTR => 4,
        libc::EIO => 5,
        libc::EBADF => 9,
        libc::EAGAIN => 11,
        libc::ENOMEM => 12,
        libc::EACCES => 13,
        libc::EINVAL => 22,
        libc::ENFILE => 23,
        libc::EMFILE => 24,
        libc::ENOTSUP => 95,
        _ => return Err("fcntl: unrecognised Darwin errno"),
    };
    Ok((-i64::from(error)) as u64)
}
