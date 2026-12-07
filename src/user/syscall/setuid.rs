use nix::libc;

pub(super) fn handle(uid: u64) -> Result<u64, &'static str> {
    if unsafe { libc::setuid(uid as libc::uid_t) } == 0 {
        return Ok(0);
    }
    match unsafe { *libc::__error() } {
        libc::EPERM => Ok((-1_i64) as u64),
        libc::EINVAL => Ok((-22_i64) as u64),
        _ => Err("setuid: unrecognised Darwin errno"),
    }
}
