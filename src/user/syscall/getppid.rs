use nix::libc;

pub(super) fn handle() -> u64 {
    unsafe { libc::getppid() as u64 }
}
