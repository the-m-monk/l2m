use nix::libc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub(super) const UNBLOCKABLE: u64 = (1 << 8) | (1 << 18);

pub(super) struct Thread {
    pub mask: AtomicU64,
    waiting: AtomicBool,
    interrupted: AtomicBool,
    pending: AtomicU64,
    pending_masks: [AtomicU64; 64],
}

impl Thread {
    pub(super) const fn new() -> Self {
        Self {
            mask: AtomicU64::new(0),
            waiting: AtomicBool::new(false),
            interrupted: AtomicBool::new(false),
            pending: AtomicU64::new(0),
            pending_masks: [const { AtomicU64::new(0) }; 64],
        }
    }

    pub(super) fn defer(&self, signal: i32) -> bool {
        if !self.waiting.load(Ordering::Acquire) {
            return false;
        }
        let index = (signal - 1) as usize;
        self.interrupted.store(true, Ordering::Relaxed);
        let bit = 1 << index;
        if self.pending.load(Ordering::Relaxed) & bit == 0 {
            self.pending_masks[index].store(self.mask.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        self.pending.fetch_or(bit, Ordering::Release);
        true
    }

    pub(super) fn take_pending(&self) -> Option<(i32, u64)> {
        let pending = self.pending.load(Ordering::Acquire);
        if pending == 0 {
            return None;
        }
        let index = pending.trailing_zeros() as usize;
        self.pending.fetch_and(!(1 << index), Ordering::AcqRel);
        Some((
            index as i32 + 1,
            self.pending_masks[index].load(Ordering::Relaxed),
        ))
    }

    pub(super) fn has_pending(&self) -> bool {
        self.pending.load(Ordering::Acquire) != 0
    }

    pub(super) fn arm(&self, mask: u64) -> Result<Waiting<'_>, &'static str> {
        if self.waiting.swap(true, Ordering::AcqRel) {
            return Err("Concurrent guest waits require kernel thread management");
        }
        let old = self.mask.swap(mask & !UNBLOCKABLE, Ordering::Relaxed);
        self.interrupted.store(false, Ordering::Relaxed);
        Ok(Waiting {
            thread: self,
            old,
            done: false,
        })
    }
}

pub(super) struct Waiting<'a> {
    thread: &'a Thread,
    old: u64,
    done: bool,
}

impl Waiting<'_> {
    pub(super) fn finish(mut self) -> Result<bool, &'static str> {
        let result = block_native();
        self.thread.mask.store(self.old, Ordering::Relaxed);
        self.thread.waiting.store(false, Ordering::Release);
        self.done = true;
        result.map(|()| self.thread.interrupted.load(Ordering::Relaxed))
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = block_native();
            self.thread.mask.store(self.old, Ordering::Relaxed);
            self.thread.waiting.store(false, Ordering::Release);
        }
    }
}

fn block_native() -> Result<(), &'static str> {
    let mut mask = 0;
    unsafe { libc::sigfillset(&mut mask) };
    if unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) } != 0 {
        return Err("Cannot block native signals during guest translation");
    }
    Ok(())
}

pub(super) struct Critical {
    old: libc::sigset_t,
}

impl Critical {
    pub(super) fn enter() -> Result<Self, &'static str> {
        let mut mask = 0;
        let mut old = 0;
        unsafe { libc::sigfillset(&mut mask) };
        if unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &mask, &mut old) } != 0 {
            return Err("Cannot enter guest signal critical section");
        }
        Ok(Self { old })
    }
}

impl Drop for Critical {
    fn drop(&mut self) {
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.old, std::ptr::null_mut()) };
    }
}

pub(super) fn with_native_mask<T>(mask: u64, call: impl FnOnce() -> T) -> Result<T, &'static str> {
    let critical = Critical::enter()?;
    let mut native = critical.old;
    update_native_mask(mask, &mut native);
    if unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &native, std::ptr::null_mut()) } != 0 {
        return Err("Cannot apply the guest signal mask during native I/O");
    }
    Ok(call())
}

pub(super) const EXCEPTION_SIGNALS: [libc::c_int; 8] = [
    libc::SIGTRAP,
    libc::SIGILL,
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGFPE,
    libc::SIGABRT,
    libc::SIGSYS,
    libc::SIGEMT,
];

const NATIVE: [libc::c_int; 32] = [
    0,
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGILL,
    libc::SIGTRAP,
    libc::SIGABRT,
    libc::SIGBUS,
    libc::SIGFPE,
    libc::SIGKILL,
    libc::SIGUSR1,
    libc::SIGSEGV,
    libc::SIGUSR2,
    libc::SIGPIPE,
    libc::SIGALRM,
    libc::SIGTERM,
    0,
    libc::SIGCHLD,
    libc::SIGCONT,
    libc::SIGSTOP,
    libc::SIGTSTP,
    libc::SIGTTIN,
    libc::SIGTTOU,
    libc::SIGURG,
    libc::SIGXCPU,
    libc::SIGXFSZ,
    libc::SIGVTALRM,
    libc::SIGPROF,
    libc::SIGWINCH,
    libc::SIGIO,
    0,
    libc::SIGSYS,
];

pub(super) fn native_number(signal: i32) -> Option<libc::c_int> {
    usize::try_from(signal)
        .ok()
        .and_then(|signal| NATIVE.get(signal))
        .copied()
        .filter(|signal| *signal != 0)
}

pub(super) fn linux_number(signal: libc::c_int) -> Option<i32> {
    (signal > 0)
        .then(|| NATIVE.iter().position(|native| *native == signal))
        .flatten()
        .map(|signal| signal as i32)
}

pub(super) fn native_mask(mask: u64) -> libc::sigset_t {
    let mut native = 0;
    for (signal, number) in NATIVE.iter().copied().enumerate().skip(1) {
        if number != 0
            && !EXCEPTION_SIGNALS.contains(&number)
            && !matches!(number, libc::SIGKILL | libc::SIGSTOP)
            && mask & (1 << (signal - 1)) != 0
        {
            native |= 1 << (number - 1);
        }
    }
    native
}

pub(super) fn linux_mask(native: libc::sigset_t) -> Result<u64, &'static str> {
    let mut mask = 0;
    let mut known = 0;
    for (signal, number) in NATIVE.iter().copied().enumerate().skip(1) {
        if number != 0 {
            let bit = 1 << (number - 1);
            known |= bit;
            if native & bit != 0 {
                mask |= 1 << (signal - 1);
            }
        }
    }
    if native & !known != 0 {
        return Err("rt_sigaction: native mask contains signals without Linux equivalents");
    }
    Ok(mask)
}

pub(super) fn update_native_mask(guest: u64, native: &mut libc::sigset_t) {
    for number in NATIVE.iter().copied().filter(|number| *number != 0) {
        *native &= !(1 << (number - 1));
    }
    for number in EXCEPTION_SIGNALS {
        *native &= !(1 << (number - 1));
    }
    *native |= native_mask(guest);
}
