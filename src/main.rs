pub mod auxtypes;
pub mod ipc;
mod kernel;
mod ttyattach;
mod user;

use auxtypes::GlobalState;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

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
    let mut tty = None;
    let mut args = state.stdargs.iter().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--ttyattach" {
            let device = args.next().filter(|arg| !arg.starts_with("--"));
            tty = Some(Path::new(device.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--ttyattach requires a device path, for example /dev/ttyS0",
                )
            })?));
        }
    }

    if kernel {
        kernel::main(&state)
    } else if let Some(device) = tty {
        ttyattach::main(&state, device)
    } else {
        user::main(&mut state)
    }
}
