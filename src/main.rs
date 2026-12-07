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

    let config = fs::read_to_string(&config_path)?
        .parse::<toml::Table>()
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid TOML in {}: {error}", config_path.display()),
            )
        })?;
    let prefix = config
        .get("prefix")
        .and_then(toml::Value::as_str)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Config option 'prefix' must be a string containing an absolute path",
            )
        })?;

    let mut state = GlobalState {
        stdargs: env::args().collect(),
        config,
        prefix,
        elf_context: None,
    };

    let kernel = state.stdargs.iter().skip(1).any(|arg| arg == "--kernel");

    if kernel {
        kernel::main(&state)
    } else {
        user::main(&mut state)
    }
}
