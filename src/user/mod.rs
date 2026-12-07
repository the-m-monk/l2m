#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod breakpoints;
pub(crate) mod elfldr;
mod exceptions;
mod handoff;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod memory;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod rtld;
mod svcpatch;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
mod syscall;

use crate::auxtypes::GlobalState;
use std::{io, os::unix::net::UnixStream, path::Path};

pub fn main(state: &mut GlobalState) -> io::Result<()> {
    let path = state.socket_path()?;
    let connection = UnixStream::connect(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("Cannot connect to socket {}: {error}", path.display()),
        )
    })?;

    if state.stdargs.iter().skip(1).any(|arg| arg == "--init") {
        return init(state, &connection);
    }

    // TODO: Send requests using this connection and crate::ipc.
    Ok(())
}

fn init(state: &mut GlobalState, _connection: &UnixStream) -> io::Result<()> {
    let context = elfldr::load(&state.prefix, Path::new("/sbin/init"))?;
    exceptions::install(&context)?;
    state.elf_context = Some(context);
    unsafe { handoff::enter(state.elf_context.as_ref().unwrap()) }
}
