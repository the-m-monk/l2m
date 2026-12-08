use nix::libc;

pub(super) fn handle() -> u64 {
    u64::from(unsafe { libc::geteuid() })
}
