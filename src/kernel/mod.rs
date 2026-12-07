use crate::auxtypes::GlobalState;
use nix::libc;
use std::{
    env, fs, io,
    os::{
        fd::AsRawFd,
        unix::{fs::MetadataExt, net::UnixListener},
    },
    path::{Path, PathBuf},
    process::{Child, Command},
};

const INIT_CHECK_INTERVAL_MS: libc::c_int = 100;

pub fn main(state: &GlobalState) -> io::Result<()> {
    let path = state.socket_path()?;
    let listener = UnixListener::bind(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("Cannot own socket {}: {error}", path.display()),
        )
    })?;
    let _socket_path = OwnedSocketPath::new(path)?;
    listener.set_nonblocking(true)?;
    let mut init = InitProcess(Command::new(env::current_exe()?).arg("--init").spawn()?);

    loop {
        if let Some(status) = init.0.try_wait()? {
            return Err(io::Error::other(format!("Init process exited: {status}")));
        }
        let mut socket = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let result = unsafe { libc::poll(&mut socket, 1, INIT_CHECK_INTERVAL_MS) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if result == 0 {
            continue;
        }
        if socket.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::other("Kernel socket polling failed"));
        }
        let _connection = match listener.accept() {
            Ok((connection, _)) => connection,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
    }
}

struct InitProcess(Child);

impl Drop for InitProcess {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

struct OwnedSocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl OwnedSocketPath {
    fn new(path: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        Ok(Self {
            path: path.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
}

impl Drop for OwnedSocketPath {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}
