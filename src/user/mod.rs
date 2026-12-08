#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod breakpoints;
pub(crate) mod elfldr;
mod exceptions;
mod handoff;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod memory;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod rtld;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod signals;
mod svcpatch;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod syscall;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod wait;

use crate::auxtypes::GlobalState;
use std::{ffi::OsString, io, path::Path};

pub fn main(state: &mut GlobalState) -> io::Result<()> {
    // TODO: Reconnect user mode to the kernel when guest execution requires IPC.
    let arguments = &state.stdargs[1..];
    let argv: Vec<OsString> = match arguments.first().map(String::as_str) {
        None => return Ok(()),
        Some("--init") => std::iter::once(OsString::from("/sbin/init"))
            .chain(arguments[1..].iter().map(OsString::from))
            .collect(),
        Some("--user" | "--") => {
            if arguments.len() == 1 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "User mode requires an executable path, for example --user /bin/busybox echo hello",
                ));
            }
            arguments[1..].iter().map(OsString::from).collect()
        }
        Some(option) if option.starts_with('-') => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Unrecognised l2m option: {option}"),
            ));
        }
        Some(_) => arguments.iter().map(OsString::from).collect(),
    };
    let path = Path::new(&argv[0]);
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Executable path must be absolute within the configured rootfs",
        ));
    }
    let context = if argv.len() == 1 {
        elfldr::load(&state.prefix, path)?
    } else {
        elfldr::load_with_argv(&state.prefix, path, &argv)?
    };
    exceptions::install(&context, &state.prefix)?;
    state.elf_context = Some(context);
    unsafe { handoff::enter(state.elf_context.as_ref().unwrap()) }
}
