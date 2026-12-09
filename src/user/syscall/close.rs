use super::{State, write};
use nix::libc;

pub(super) fn handle(state: &State, fd: u64) -> Result<u64, &'static str> {
    let fd = fd as libc::c_int;
    let result = unsafe { libc::close(fd) };
    let result = write::native_result(result as libc::ssize_t, "close: unrecognised Darwin errno");
    state.directories.forget(fd)?;
    result
}
