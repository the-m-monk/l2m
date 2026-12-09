mod brk;
mod clock_gettime;
mod close;
mod exit_group;
mod fcntl;
mod fs;
mod getcwd;
mod getdents64;
mod geteuid;
mod getgid;
mod getpgid;
mod getpid;
mod getppid;
mod getuid;
mod ioctl;
mod mmap;
mod mprotect;
mod munmap;
mod newfstatat;
mod openat;
mod ppoll;
mod read;
mod rt_sigaction;
mod rt_sigprocmask;
mod set_tid_address;
mod setgid;
mod setpgid;
mod setuid;
mod uname;
mod write;
mod writev;

use std::sync::atomic::{AtomicU64, Ordering};

pub(super) fn update_native_signal_mask(state: &State, mask: &mut nix::libc::sigset_t) {
    super::signals::update_native_mask(state.signals.mask.load(Ordering::Relaxed), mask);
}

pub(super) fn deliver_signal(state: &State, signal: nix::libc::c_int) -> Result<(), &'static str> {
    rt_sigaction::deliver(state, signal)
}

pub(super) fn finish(state: &State) -> Result<(), &'static str> {
    if !state.signals.has_pending() {
        return Ok(());
    }
    let _critical = super::signals::Critical::enter()?;
    while let Some((signal, mask)) = state.signals.take_pending() {
        let old = state.signals.mask.swap(mask, Ordering::Relaxed);
        let result = rt_sigaction::deliver_pending(state, signal);
        state.signals.mask.store(old, Ordering::Relaxed);
        result?;
    }
    Ok(())
}

pub(super) struct State {
    tid: u32,
    clear_child_tid: AtomicU64,
    signals: super::signals::Thread,
    wait: super::wait::Thread,
    signal_actions: [rt_sigaction::Slot; 64],
    heap: brk::Heap,
    page_size: usize,
    root: fs::Root,
    directories: getdents64::Directories,
}

impl State {
    pub(super) fn new(
        tid: u32,
        program_break: usize,
        page_size: usize,
        prefix: &std::path::Path,
    ) -> std::io::Result<Self> {
        let root = fs::Root::new(prefix)?;
        root.set_working_directory()?;
        Ok(Self {
            tid,
            clear_child_tid: AtomicU64::new(0),
            signals: super::signals::Thread::new(),
            wait: super::wait::Thread::new()?,
            signal_actions: [const { rt_sigaction::Slot::new() }; 64],
            heap: brk::Heap::new(program_break, page_size),
            page_size,
            root,
            directories: getdents64::Directories::new(),
        })
    }
}

pub(super) fn dispatch(
    state: &State,
    number: u32,
    arguments: [u64; 6],
) -> Result<u64, &'static str> {
    match number {
        17 => getcwd::handle(state, arguments),
        25 => fcntl::handle(state, arguments),
        29 => ioctl::handle(arguments),
        56 => openat::handle(state, arguments),
        57 => close::handle(state, arguments[0]),
        61 => getdents64::handle(state, arguments),
        63 => read::handle(state, arguments),
        64 => write::handle(state, arguments),
        66 => writev::handle(state, arguments),
        73 => ppoll::handle(state, arguments),
        79 => newfstatat::handle(state, arguments),
        94 => exit_group::handle(arguments[0]),
        96 => Ok(set_tid_address::handle(state, arguments[0])),
        113 => clock_gettime::handle(arguments),
        134 => rt_sigaction::handle(state, arguments),
        135 => Ok(rt_sigprocmask::handle(state, arguments)),
        144 => setgid::handle(arguments[0]),
        146 => setuid::handle(arguments[0]),
        154 => setpgid::handle(arguments[0], arguments[1]),
        155 => getpgid::handle(arguments[0]),
        160 => uname::handle(arguments[0]),
        172 => Ok(getpid::handle()),
        173 => Ok(getppid::handle()),
        174 => Ok(getuid::handle()),
        175 => Ok(geteuid::handle()),
        176 => Ok(getgid::handle()),
        214 => Ok(brk::handle(state, arguments[0])),
        215 => munmap::handle(state, arguments),
        222 => mmap::handle(state, arguments),
        226 => mprotect::handle(state, arguments),
        _ => Err("Unimplemented Linux syscall"),
    }
}
