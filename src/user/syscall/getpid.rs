use nix::libc;

pub(super) fn handle() -> u64 {
    unsafe { libc::getpid() as u64 }
}
