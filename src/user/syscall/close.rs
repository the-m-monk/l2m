use super::write;
use nix::libc;

pub(super) fn handle(fd: u64) -> Result<u64, &'static str> {
    let result = unsafe { libc::close(fd as libc::c_int) };
    write::native_result(result as libc::ssize_t, "close: unrecognised Darwin errno")
}
