use crate::auxtypes::GlobalState;
use std::{io, os::unix::net::UnixStream};

pub fn main(state: &GlobalState) -> io::Result<()> {
    let path = state.socket_path()?;
    let _connection = UnixStream::connect(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("Cannot connect to socket {}: {error}", path.display()),
        )
    })?;

    // TODO: Send requests using this connection and crate::ipc.
    Ok(())
}
