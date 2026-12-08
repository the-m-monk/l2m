use nix::libc;

pub(super) fn handle(pid: u64, group: u64) -> Result<u64, &'static str> {
    if unsafe { libc::setpgid(pid as libc::pid_t, group as libc::pid_t) } == 0 {
        return Ok(0);
    }
    let error = match unsafe { *libc::__error() } {
        libc::EPERM => 1,
        libc::ESRCH => 3,
        libc::EACCES => 13,
        libc::EINVAL => 22,
        _ => return Err("setpgid: unrecognised Darwin errno"),
    };
    Ok((-i64::from(error)) as u64)
}
