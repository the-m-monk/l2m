use nix::libc;

pub(super) fn handle(status: u64) -> ! {
    unsafe { libc::_exit(status as libc::c_int) }
}
