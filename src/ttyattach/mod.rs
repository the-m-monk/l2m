use crate::auxtypes::GlobalState;
use std::{io, path::Path};

pub fn main(_state: &GlobalState, _device: &Path) -> io::Result<()> {
    // TODO: Attach to the requested Linux TTY.
    Ok(())
}
