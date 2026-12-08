use nix::libc;

pub(super) fn handle(pid: u64) -> Result<u64, &'static str> {
    let group = unsafe { libc::getpgid(pid as libc::pid_t) };
    if group >= 0 {
        return Ok(group as u64);
    }
    let error = match unsafe { *libc::__error() } {
        libc::EPERM => 1,
        libc::ESRCH => 3,
        libc::EINVAL => 22,
        _ => return Err("getpgid: unrecognised Darwin errno"),
    };
    Ok((-i64::from(error)) as u64)
}
