use super::{
    State,
    fs::{Error, PATH_MAX, pathname},
};
use nix::libc;

const O_CREAT: u32 = 0x40;
const O_EXCL: u32 = 0x80;
const O_NOCTTY: u32 = 0x100;
const O_TRUNC: u32 = 0x200;
const O_APPEND: u32 = 0x400;
const O_NONBLOCK: u32 = 0x800;
const O_DSYNC: u32 = 0x1000;
const O_DIRECTORY: u32 = 0x4000;
const O_NOFOLLOW: u32 = 0x8000;
const O_LARGEFILE: u32 = 0x20000;
const O_CLOEXEC: u32 = 0x80000;
const O_SYNC: u32 = 0x100000;

const FLAGS: [(u32, i32); 10] = [
    (O_CREAT, libc::O_CREAT),
    (O_EXCL, libc::O_EXCL),
    (O_NOCTTY, libc::O_NOCTTY),
    (O_TRUNC, libc::O_TRUNC),
    (O_APPEND, libc::O_APPEND),
    (O_NONBLOCK, libc::O_NONBLOCK),
    (O_DSYNC, libc::O_DSYNC),
    (O_DIRECTORY, libc::O_DIRECTORY),
    (O_NOFOLLOW, libc::O_NOFOLLOW),
    (O_CLOEXEC, libc::O_CLOEXEC),
];

fn translate(flags: u32) -> Result<i32, &'static str> {
    let mut native = match flags & 3 {
        0 => libc::O_RDONLY,
        1 => libc::O_WRONLY,
        2 => libc::O_RDWR,
        _ => return Err("openat: unsupported access mode"),
    };
    let mut known = 3 | O_LARGEFILE | O_SYNC;
    for (guest, host) in FLAGS {
        known |= guest;
        if flags & guest != 0 {
            native |= host;
        }
    }
    if flags & !known != 0 {
        return Err("openat: unsupported Linux flags");
    }
    if flags & O_SYNC != 0 {
        native |= libc::O_SYNC;
    }
    Ok(native)
}

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [fd, name, flags, mode, ..] = arguments;
    let flags = flags as u32;
    let native = translate(flags)?;
    if flags & (O_CREAT | O_DIRECTORY) == O_CREAT | O_DIRECTORY {
        return Ok((-22_i64) as u64);
    }
    let result = (|| {
        let mut path = [0; PATH_MAX];
        let length = pathname(name, &mut path, state.page_size)?;
        state.root.open(
            fd as i32,
            &mut path,
            length,
            native,
            (mode & 0o7777) as libc::mode_t,
        )
    })();
    match result {
        Ok(fd) => Ok(fd as u64),
        Err(Error::Linux(error)) => Ok((-i64::from(error)) as u64),
        Err(Error::Unsupported(reason)) => Err(reason),
    }
}
