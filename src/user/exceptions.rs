#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use macos::install;

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
pub fn install(_context: &crate::auxtypes::ElfContext) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Guest exception handling requires ARM64 macOS",
    ))
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod macos {
    use crate::auxtypes::ElfContext;
    use nix::libc;
    use std::{fmt, fmt::Write, io, sync::OnceLock};

    struct HandlerState {
        addresses: Box<[usize]>,
        stack: usize,
        stack_size: usize,
    }

    impl Drop for HandlerState {
        fn drop(&mut self) {
            unsafe { libc::munmap(self.stack as *mut libc::c_void, self.stack_size) };
        }
    }

    static STATE: OnceLock<HandlerState> = OnceLock::new();

    pub fn install(context: &ElfContext) -> io::Result<()> {
        let mut addresses = std::iter::once(&context.executable)
            .chain(context.interpreter.iter())
            .flat_map(|image| &image.breakpoints)
            .map(|breakpoint| {
                breakpoint.runtime_address.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Cannot register a breakpoint without a runtime address",
                    )
                })
            })
            .collect::<io::Result<Vec<_>>>()?;
        addresses.sort_unstable();
        addresses.dedup();
        let stack_size = 64 * 1024;
        let stack = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                stack_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if stack == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        STATE
            .set(HandlerState {
                addresses: addresses.into_boxed_slice(),
                stack: stack as usize,
                stack_size,
            })
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "Exception handlers are installed",
                )
            })?;
        let state = STATE.get().unwrap();
        let stack = libc::stack_t {
            ss_sp: state.stack as *mut libc::c_void,
            ss_size: state.stack_size,
            ss_flags: 0,
        };
        if unsafe { libc::sigaltstack(&stack, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = handle as *const () as libc::sighandler_t;
        action.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
        unsafe { libc::sigfillset(&mut action.sa_mask) };
        for signal in [
            libc::SIGTRAP,
            libc::SIGILL,
            libc::SIGSEGV,
            libc::SIGBUS,
            libc::SIGFPE,
            libc::SIGABRT,
            libc::SIGSYS,
            libc::SIGEMT,
        ] {
            if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    extern "C" fn handle(
        signal: libc::c_int,
        info: *mut libc::siginfo_t,
        context: *mut libc::c_void,
    ) {
        let pc = unsafe {
            context
                .cast::<libc::ucontext_t>()
                .as_ref()
                .and_then(|context| context.uc_mcontext.as_ref())
                .map_or(0, |context| context.__ss.__pc as usize)
        };
        let code = unsafe { info.as_ref().map_or(0, |info| info.si_code) };
        let is_svc_breakpoint = signal == libc::SIGTRAP
            && STATE
                .get()
                .is_some_and(|state| state.addresses.binary_search(&pc).is_ok());
        let name = match signal {
            libc::SIGTRAP => "SIGTRAP",
            libc::SIGILL => "SIGILL",
            libc::SIGSEGV => "SIGSEGV",
            libc::SIGBUS => "SIGBUS",
            libc::SIGFPE => "SIGFPE",
            libc::SIGABRT => "SIGABRT",
            libc::SIGSYS => "SIGSYS",
            libc::SIGEMT => "SIGEMT",
            _ => "UNKNOWN",
        };
        let mut message = Message {
            bytes: [0; 256],
            length: 0,
        };
        let _ = writeln!(
            message,
            "l2m exception: signal={name} code={code} pc={pc:#x} is_svc_breakpoint={is_svc_breakpoint}"
        );
        unsafe {
            libc::write(
                libc::STDERR_FILENO,
                message.bytes.as_ptr().cast(),
                message.length,
            );
            libc::_exit(128 + signal);
        }
    }

    struct Message {
        bytes: [u8; 256],
        length: usize,
    }

    impl fmt::Write for Message {
        fn write_str(&mut self, string: &str) -> fmt::Result {
            let end = self.length.checked_add(string.len()).ok_or(fmt::Error)?;
            let destination = self.bytes.get_mut(self.length..end).ok_or(fmt::Error)?;
            destination.copy_from_slice(string.as_bytes());
            self.length = end;
            Ok(())
        }
    }
}
