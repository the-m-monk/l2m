use super::{
    super::{exceptions, memory, signals},
    State,
};
use nix::libc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const SIGSET_SIZE: u64 = 8;
const SIGKILL: i32 = 9;
const SIGSTOP: i32 = 19;
const UNBLOCKABLE: u64 = (1 << (SIGKILL - 1)) | (1 << (SIGSTOP - 1));
const SA_NOCLDSTOP: u64 = 1;
const SA_NOCLDWAIT: u64 = 2;
const SA_SIGINFO: u64 = 4;
const SA_RESTORER: u64 = 0x0400_0000;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;
const KNOWN_FLAGS: u64 = SA_NOCLDSTOP
    | SA_NOCLDWAIT
    | SA_SIGINFO
    | SA_RESTORER
    | SA_ONSTACK
    | SA_RESTART
    | SA_NODEFER
    | SA_RESETHAND;
const LINUX_EINVAL: u64 = (-22_i64) as u64;
const LINUX_EFAULT: u64 = (-14_i64) as u64;

#[repr(C)]
#[derive(Clone, Copy)]
struct Action {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

const ACTION_SIZE: usize = std::mem::size_of::<Action>();

pub(super) struct Slot {
    handler: AtomicU64,
    flags: AtomicU64,
    restorer: AtomicU64,
    mask: AtomicU64,
    registered: AtomicBool,
}

impl Slot {
    pub(super) const fn new() -> Self {
        Self {
            handler: AtomicU64::new(0),
            flags: AtomicU64::new(0),
            restorer: AtomicU64::new(0),
            mask: AtomicU64::new(0),
            registered: AtomicBool::new(false),
        }
    }

    fn load(&self) -> Action {
        Action {
            handler: self.handler.load(Ordering::Relaxed),
            flags: self.flags.load(Ordering::Relaxed),
            restorer: self.restorer.load(Ordering::Relaxed),
            mask: self.mask.load(Ordering::Relaxed),
        }
    }

    fn store(&self, action: Action) {
        self.handler.store(action.handler, Ordering::Relaxed);
        self.flags.store(action.flags, Ordering::Relaxed);
        self.restorer.store(action.restorer, Ordering::Relaxed);
        self.mask.store(action.mask, Ordering::Relaxed);
        self.registered.store(true, Ordering::Release);
    }
}

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [signal, action, old_action, size, ..] = arguments;
    if size != SIGSET_SIZE {
        return Ok(LINUX_EINVAL);
    }
    let new = if action == 0 {
        None
    } else {
        let Ok(address) = usize::try_from(action) else {
            return Ok(LINUX_EFAULT);
        };
        if !memory::check_guest_range(address, ACTION_SIZE, libc::PROT_READ) {
            return Ok(LINUX_EFAULT);
        }
        Some(unsafe { std::ptr::read_unaligned(address as *const Action) })
    };
    let signal = signal as u32 as i32;
    if !(1..=64).contains(&signal) || (new.is_some() && matches!(signal, SIGKILL | SIGSTOP)) {
        return Ok(LINUX_EINVAL);
    }
    let native_number = signals::native_number(signal)
        .ok_or("rt_sigaction: signal has no supported Darwin equivalent")?;
    let slot = &state.signal_actions[(signal - 1) as usize];
    let registered = slot.registered.load(Ordering::Acquire);
    let stored = slot.load();
    let new = if let Some(mut new) = new {
        let canonical = new.flags as u32 as i32 as i64 as u64;
        if (new.flags >> 32 != 0 && new.flags != canonical)
            || new.flags as u32 as u64 & !KNOWN_FLAGS != 0
        {
            return Err("rt_sigaction: unsupported action flags");
        }
        new.flags &= KNOWN_FLAGS;
        if new.flags & (SA_SIGINFO | SA_ONSTACK) != 0 {
            return Err("rt_sigaction: SA_SIGINFO and guest alternate stacks are unsupported");
        }
        if new.handler > 1 && !guest_code(new.handler) {
            return Err("rt_sigaction: handler is not an aligned guest executable address");
        }
        if new.handler > 1 && new.flags & SA_RESTORER != 0 && !standard_restorer(new.restorer) {
            return Err("rt_sigaction: custom Linux signal restorers are unsupported");
        }
        new.mask &= !UNBLOCKABLE;
        Some(new)
    } else {
        None
    };
    let old = if matches!(signal, SIGKILL | SIGSTOP) {
        stored
    } else if signals::EXCEPTION_SIGNALS.contains(&native_number) {
        if new.is_some() {
            return Err("rt_sigaction: signal is reserved for l2m exception interception");
        }
        stored
    } else {
        let native = new.map(native_action);
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::sigaction(
                native_number,
                native.as_ref().map_or(std::ptr::null(), std::ptr::from_ref),
                &mut previous,
            )
        } != 0
        {
            return native_error();
        }
        if let Some(new) = new {
            slot.store(new);
        }
        if old_action == 0 {
            stored
        } else {
            from_native(stored, registered, &previous)?
        }
    };
    if old_action != 0 {
        let Ok(address) = usize::try_from(old_action) else {
            return Ok(LINUX_EFAULT);
        };
        if !memory::check_guest_range(address, ACTION_SIZE, libc::PROT_WRITE) {
            return Ok(LINUX_EFAULT);
        }
        unsafe { std::ptr::write_unaligned(address as *mut Action, old) };
    }
    Ok(0)
}

fn guest_code(address: u64) -> bool {
    address.is_multiple_of(4)
        && usize::try_from(address)
            .ok()
            .is_some_and(|address| memory::check_guest_range(address, 4, libc::PROT_EXEC))
}

fn standard_restorer(address: u64) -> bool {
    if !guest_code(address)
        || !memory::check_guest_range(address as usize, 8, libc::PROT_READ | libc::PROT_EXEC)
    {
        return false;
    }
    let instructions = unsafe { std::ptr::read_unaligned(address as *const [u32; 2]) };
    matches!(instructions[0], 0xd280_1168 | 0x5280_1168)
        && matches!(instructions[1], 0xd420_0000 | 0xd400_0001)
}

fn native_action(action: Action) -> libc::sigaction {
    let mut native: libc::sigaction = unsafe { std::mem::zeroed() };
    native.sa_sigaction = if action.handler <= 1 {
        action.handler as libc::sighandler_t
    } else {
        exceptions::deliver_signal as *const () as libc::sighandler_t
    };
    for (guest, host) in FLAG_MAP {
        if action.flags & guest != 0 {
            native.sa_flags |= host;
        }
    }
    native.sa_mask = signals::native_mask(if action.handler > 1 {
        u64::MAX
    } else {
        action.mask
    });
    native
}

const FLAG_MAP: [(u64, libc::c_int); 5] = [
    (SA_NOCLDSTOP, libc::SA_NOCLDSTOP),
    (SA_NOCLDWAIT, libc::SA_NOCLDWAIT),
    (SA_RESTART, libc::SA_RESTART),
    (SA_NODEFER, libc::SA_NODEFER),
    (SA_RESETHAND, libc::SA_RESETHAND),
];

fn from_native(
    stored: Action,
    registered: bool,
    native: &libc::sigaction,
) -> Result<Action, &'static str> {
    let handler = native.sa_sigaction as u64;
    if handler == exceptions::deliver_signal as *const () as u64 {
        if registered && stored.handler > 1 {
            return Ok(stored);
        }
        return Err("rt_sigaction: native bridge has no matching guest action");
    }
    if handler > 1 {
        return Err("rt_sigaction: existing native handler is not a guest action");
    }
    if registered && stored.handler == handler {
        return Ok(stored);
    }
    let mut flags = 0;
    let mut known = 0;
    for (guest, host) in FLAG_MAP {
        known |= host;
        if native.sa_flags & host != 0 {
            flags |= guest;
        }
    }
    if native.sa_flags & !known != 0 {
        return Err("rt_sigaction: existing native action has unsupported flags");
    }
    Ok(Action {
        handler,
        flags,
        restorer: 0,
        mask: signals::linux_mask(native.sa_mask)?,
    })
}

fn native_error() -> Result<u64, &'static str> {
    let error = match unsafe { *libc::__error() } {
        libc::EPERM => 1,
        libc::ENOMEM => 12,
        libc::EFAULT => 14,
        libc::EINVAL => 22,
        libc::ENOTSUP => 95,
        _ => return Err("rt_sigaction: unrecognised Darwin errno"),
    };
    Ok((-i64::from(error)) as u64)
}

pub(super) fn deliver(state: &State, native: libc::c_int) -> Result<(), &'static str> {
    let signal = signals::linux_number(native).ok_or("Native signal has no Linux equivalent")?;
    let slot = &state.signal_actions[(signal - 1) as usize];
    let registered = slot.registered.load(Ordering::Acquire);
    let action = slot.load();
    if !registered || action.handler <= 1 {
        return Err("Native signal has no registered guest handler");
    }
    let mut native_mask = 0;
    if unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut native_mask) } != 0
    {
        return Err("Cannot read the native signal mask during guest delivery");
    }
    let old = state.signals.mask.load(Ordering::Relaxed);
    let bit = 1 << (signal - 1);
    if old & bit != 0 {
        return Err("Native signal arrived while blocked by the guest mask");
    }
    if state.signals.defer(signal) {
        return Ok(());
    }
    let mut mask = old | action.mask;
    if action.flags & SA_NODEFER == 0 {
        mask |= bit;
    }
    state
        .signals
        .mask
        .store(mask & !UNBLOCKABLE, Ordering::Relaxed);
    if action.flags & SA_RESETHAND != 0 {
        slot.handler.store(0, Ordering::Relaxed);
    }
    signals::update_native_mask(mask, &mut native_mask);
    if unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &native_mask, std::ptr::null_mut()) } != 0
    {
        return Err("Cannot apply the guest handler signal mask");
    }
    unsafe { invoke(action.handler as usize, signal) };
    let blocked = signals::native_mask(u64::MAX);
    if unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, std::ptr::null_mut()) } != 0 {
        return Err("Cannot restore signal masking after guest delivery");
    }
    state.signals.mask.store(old, Ordering::Relaxed);
    Ok(())
}

pub(super) fn deliver_pending(state: &State, signal: i32) -> Result<(), &'static str> {
    let action = state.signal_actions[(signal - 1) as usize].load();
    let native =
        signals::native_number(signal).ok_or("Pending guest signal has no native equivalent")?;
    if action.handler == 1 {
        return Ok(());
    }
    if action.handler == 0 {
        if unsafe { libc::raise(native) } != 0 {
            return Err("Cannot raise a pending default guest signal");
        }
        let mut mask = 0;
        unsafe { libc::sigaddset(&mut mask, native) };
        if unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut()) } != 0 {
            return Err("Cannot deliver a pending default guest signal");
        }
        return Ok(());
    }
    deliver(state, native)
}

#[unsafe(naked)]
unsafe extern "C" fn invoke(_handler: usize, _signal: libc::c_int) {
    std::arch::naked_asm!(
        "stp x29, x30, [sp, #-32]!",
        "str x18, [sp, #16]",
        "mov x29, sp",
        "mov x16, x0",
        "mov w0, w1",
        "blr x16",
        "ldr x18, [sp, #16]",
        "ldp x29, x30, [sp], #32",
        "ret",
    );
}
