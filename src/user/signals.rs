use nix::libc;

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
