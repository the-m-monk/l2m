#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use macos::install;

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(super) extern "C" fn deliver_signal(signal: nix::libc::c_int) {
    macos::deliver_signal(signal)
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(super) fn update_image(
    image: Option<super::breakpoints::Image>,
    start: usize,
    end: usize,
) -> std::io::Result<()> {
    macos::update_image(image, start, end)
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
pub fn install(
    _context: &crate::auxtypes::ElfContext,
    _prefix: &std::path::Path,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Guest exception handling requires ARM64 macOS",
    ))
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod macos {
    use super::super::{
        breakpoints::{Image, Instruction, Registry},
        rtld, signals, syscall,
    };
    use crate::auxtypes::ElfContext;
    use nix::libc;
    use std::{
        fmt,
        fmt::Write,
        io,
        sync::{
            OnceLock,
            atomic::{AtomicU64, Ordering},
        },
    };

    const MESSAGE_SIZE: usize = 4096;

    struct HandlerState {
        registry: Registry,
        syscall: syscall::State,
        thread_pointer: AtomicU64,
        owner: usize,
        stack: usize,
        stack_size: usize,
    }

    impl Drop for HandlerState {
        fn drop(&mut self) {
            unsafe { libc::munmap(self.stack as *mut libc::c_void, self.stack_size) };
        }
    }

    static STATE: OnceLock<HandlerState> = OnceLock::new();

    pub fn install(context: &ElfContext, prefix: &std::path::Path) -> io::Result<()> {
        let syscall = syscall::State::new(1, context.initial_brk, context.page_size, prefix)?;
        let images = std::iter::once(&context.executable)
            .chain(context.interpreter.iter())
            .map(|image| Image {
                path: image.path.to_string_lossy().into_owned().into_boxed_str(),
                load_bias: image.load_bias,
                start: image.mapping.address(),
                end: image.mapping.address() + image.mapping.size(),
                breakpoints: image.breakpoints.clone().into_boxed_slice(),
            })
            .collect();
        let registry = Registry::new(images)?;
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
                registry,
                syscall,
                thread_pointer: AtomicU64::new(context.registers.tpidr_el0),
                owner: unsafe { libc::pthread_self() } as usize,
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
        for signal in signals::EXCEPTION_SIGNALS {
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
        if unsafe { rtld::discover(signal, info, context) } {
            return;
        }
        let mut state = unsafe {
            context
                .cast::<libc::ucontext_t>()
                .as_mut()
                .and_then(|context| context.uc_mcontext.as_mut())
        };
        let pc = state.as_ref().map_or(0, |state| state.__ss.__pc as usize);
        let code = unsafe { info.as_ref().map_or(0, |info| info.si_code) };
        let registered = STATE.get().map(|state| state.registry.read());
        let instruction = if signal == libc::SIGTRAP {
            registered.as_ref().and_then(|state| state.instruction(pc))
        } else {
            None
        };
        let is_svc_breakpoint = matches!(instruction, Some(Instruction::Svc));
        let mut syscall_error = None;
        if let (Some(handler), Some(state), Some(instruction)) =
            (STATE.get(), state.as_deref_mut(), instruction)
            && unsafe { libc::pthread_self() } as usize == handler.owner
            && state.__es.__esr >> 26 == 0x3c
            && state.__es.__esr & 0xffff == 0
            && let Some(next) = state.__ss.__pc.checked_add(4)
        {
            let registers = &mut state.__ss;
            let handled = match instruction {
                Instruction::Svc => match syscall::dispatch(
                    &handler.syscall,
                    registers.__x[8] as u32,
                    registers.__x[..6].try_into().unwrap(),
                ) {
                    Ok(result) => {
                        registers.__x[0] = result;
                        true
                    }
                    Err(error) => {
                        syscall_error = Some(error);
                        false
                    }
                },
                Instruction::ReadThreadPointer(register) => {
                    write_register(
                        registers,
                        register,
                        handler.thread_pointer.load(Ordering::Relaxed),
                    );
                    true
                }
                Instruction::WriteThreadPointer(register) => {
                    handler
                        .thread_pointer
                        .store(read_register(registers, register), Ordering::Relaxed);
                    true
                }
            };
            if handled {
                registers.__pc = next;
                if matches!(instruction, Instruction::Svc) {
                    if let Err(error) = syscall::finish(&handler.syscall) {
                        syscall_error = Some(error);
                    } else {
                        let mask = unsafe { &mut (*context.cast::<libc::ucontext_t>()).uc_sigmask };
                        syscall::update_native_signal_mask(&handler.syscall, mask);
                        return;
                    }
                } else {
                    return;
                }
            }
        }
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
            bytes: [0; MESSAGE_SIZE],
            length: 0,
        };
        let _ = writeln!(
            message,
            "l2m exception: signal={name} code={code} pc={pc:#x} is_svc_breakpoint={is_svc_breakpoint}"
        );
        if let Some(error) = syscall_error {
            let _ = writeln!(message, "syscall_error={error}");
        }
        if let Some(image) = registered.as_ref().and_then(|state| {
            state
                .images
                .iter()
                .find(|image| pc >= image.start && pc < image.end)
        }) && let Some(elf_pc) = pc.checked_sub(image.load_bias)
        {
            let _ = writeln!(
                message,
                "image={} elf_pc={elf_pc:#x} load_bias={:#x}",
                image.path, image.load_bias
            );
        }
        if let Some(state) = state {
            let registers = &state.__ss;
            if is_svc_breakpoint {
                let number = registers.__x[8] as u32;
                let _ = writeln!(
                    message,
                    "linux_syscall={number} ({number:#x}) args=[{:#x}, {:#x}, {:#x}, {:#x}, {:#x}, {:#x}]",
                    registers.__x[0],
                    registers.__x[1],
                    registers.__x[2],
                    registers.__x[3],
                    registers.__x[4],
                    registers.__x[5]
                );
            }
            for (index, value) in registers.__x.iter().enumerate() {
                let _ = write!(message, "x{index:02}={value:#018x}");
                if index % 3 == 2 || index == registers.__x.len() - 1 {
                    let _ = writeln!(message);
                } else {
                    let _ = write!(message, " ");
                }
            }
            let _ = writeln!(
                message,
                "x29(fp)={:#018x} x30(lr)={:#018x}\nsp={:#018x} pc={:#018x} cpsr={:#010x}",
                registers.__fp, registers.__lr, registers.__sp, registers.__pc, registers.__cpsr
            );
            let _ = writeln!(
                message,
                "esr={:#010x} far={:#018x} exception={}",
                state.__es.__esr, state.__es.__far, state.__es.__exception
            );
        }
        unsafe {
            let mut written = 0;
            while written < message.length {
                let result = libc::write(
                    libc::STDERR_FILENO,
                    message.bytes.as_ptr().add(written).cast(),
                    message.length - written,
                );
                if result <= 0 {
                    break;
                }
                written += result as usize;
            }
            libc::_exit(128 + signal);
        }
    }

    pub(super) fn deliver_signal(signal: libc::c_int) {
        let errno = unsafe { *libc::__error() };
        let result = STATE
            .get()
            .ok_or("Guest signal delivery before exception setup")
            .and_then(|state| {
                if unsafe { libc::pthread_self() } as usize != state.owner {
                    return Err("Guest signal delivery on another native thread is unsupported");
                }
                syscall::deliver_signal(&state.syscall, signal)
            });
        if let Err(error) = result {
            let mut message = Message {
                bytes: [0; MESSAGE_SIZE],
                length: 0,
            };
            let _ = writeln!(message, "l2m signal: native_signal={signal} error={error}");
            unsafe {
                libc::write(
                    libc::STDERR_FILENO,
                    message.bytes.as_ptr().cast(),
                    message.length,
                );
                libc::_exit(128 + signal);
            }
        }
        unsafe { *libc::__error() = errno };
    }

    fn read_register(registers: &libc::__darwin_arm_thread_state64, register: u32) -> u64 {
        match register {
            0..=28 => registers.__x[register as usize],
            29 => registers.__fp,
            30 => registers.__lr,
            _ => 0,
        }
    }

    fn write_register(
        registers: &mut libc::__darwin_arm_thread_state64,
        register: u32,
        value: u64,
    ) {
        match register {
            0..=28 => registers.__x[register as usize] = value,
            29 => registers.__fp = value,
            30 => registers.__lr = value,
            _ => {}
        }
    }

    pub(super) fn update_image(image: Option<Image>, start: usize, end: usize) -> io::Result<()> {
        STATE
            .get()
            .ok_or_else(|| io::Error::other("Exception handlers are not installed"))?
            .registry
            .replace_image(image, start, end)
    }

    struct Message {
        bytes: [u8; MESSAGE_SIZE],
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
