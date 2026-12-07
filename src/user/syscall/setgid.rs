use nix::libc;

pub(super) fn handle(gid: u64) -> Result<u64, &'static str> {
    if unsafe { libc::setgid(gid as libc::gid_t) } == 0 {
        return Ok(0);
    }
    match unsafe { *libc::__error() } {
        libc::EPERM => Ok((-1_i64) as u64),
        libc::EINVAL => Ok((-22_i64) as u64),
        _ => Err("setgid: unrecognised Darwin errno"),
    }
}
