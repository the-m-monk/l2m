use crate::auxtypes::GlobalState;
use std::{
    env, fs, io,
    os::unix::{fs::MetadataExt, net::UnixListener},
    path::{Path, PathBuf},
    process::Command,
    thread,
};

pub fn main(state: &GlobalState) -> io::Result<()> {
    let path = state.socket_path()?;
    let listener = UnixListener::bind(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("Cannot own socket {}: {error}", path.display()),
        )
    })?;
    let _socket_path = OwnedSocketPath::new(path)?;
    let mut init = Command::new(env::current_exe()?).arg("--init").spawn()?;
    thread::spawn(move || {
        let _ = init.wait();
    });

    for connection in listener.incoming() {
        let _connection = match connection {
            Ok(connection) => connection,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
    }

    Ok(())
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
