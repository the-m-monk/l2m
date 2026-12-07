pub mod auxtypes;
pub mod ipc;
mod kernel;
mod user;

use auxtypes::GlobalState;
use std::{env, fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    let home = env::var_os("HOME")
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set"))?;
    let config_path = PathBuf::from(home).join("Library/Application Support/l2m/config.toml");

    if !config_path.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Config file not found: {}", config_path.display()),
        ));
    }

    let state = GlobalState {
        stdargs: env::args().collect(),
        config: fs::read_to_string(&config_path)?
            .parse::<toml::Table>()
            .map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Invalid TOML in {}: {error}", config_path.display()),
                )
            })?,
    };

    let kernel = state.stdargs.iter().skip(1).any(|arg| arg == "--kernel");

    if kernel {
        kernel::main(&state)
    } else {
        user::main(&state)
    }
}
