use super::{
    super::memory,
    State,
    fs::{AT_EMPTY_PATH, AT_NO_AUTOMOUNT, AT_SYMLINK_NOFOLLOW, Error, PATH_MAX, pathname},
};
use nix::libc;

#[repr(C)]
struct Stat {
    device: u64,
    inode: u64,
    mode: u32,
    links: u32,
    uid: u32,
    gid: u32,
    rdev: u64,
    pad: u64,
    size: i64,
    block_size: i32,
    pad2: u32,
    blocks: i64,
    atime: i64,
    atime_nsec: u64,
    mtime: i64,
    mtime_nsec: u64,
    ctime: i64,
    ctime_nsec: u64,
    unused: [u32; 2],
}

const _: () = assert!(std::mem::size_of::<Stat>() == 128);

fn device(native: libc::dev_t) -> u64 {
    let major = libc::major(native) as u64;
    let minor = libc::minor(native) as u64;
    ((major & 0xfff) << 8) | (minor & 0xff) | ((major & !0xfff) << 32) | ((minor & !0xff) << 12)
}

fn translate(native: libc::stat) -> Result<Stat, Error> {
    let kind = match native.st_mode & libc::S_IFMT {
        libc::S_IFIFO => 0o010000,
        libc::S_IFCHR => 0o020000,
        libc::S_IFDIR => 0o040000,
        libc::S_IFBLK => 0o060000,
        libc::S_IFREG => 0o100000,
        libc::S_IFLNK => 0o120000,
        libc::S_IFSOCK => 0o140000,
        _ => {
            return Err(Error::Unsupported(
                "newfstatat: unsupported Darwin file type",
            ));
        }
    };
    Ok(Stat {
        device: device(native.st_dev),
        inode: native.st_ino,
        mode: kind | u32::from(native.st_mode & 0o7777),
        links: u32::from(native.st_nlink),
        uid: native.st_uid,
        gid: native.st_gid,
        rdev: device(native.st_rdev),
        pad: 0,
        size: native.st_size,
        block_size: native.st_blksize,
        pad2: 0,
        blocks: native.st_blocks,
        atime: native.st_atime,
        atime_nsec: native.st_atime_nsec as u64,
        mtime: native.st_mtime,
        mtime_nsec: native.st_mtime_nsec as u64,
        ctime: native.st_ctime,
        ctime_nsec: native.st_ctime_nsec as u64,
        unused: [0; 2],
    })
}

pub(super) fn handle(state: &State, arguments: [u64; 6]) -> Result<u64, &'static str> {
    let [fd, name, buffer, flags, ..] = arguments;
    let flags = flags as u32;
    if flags & !(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH) != 0 {
        return Err("newfstatat: unsupported flags");
    }
    let result = (|| {
        let mut path = [0; PATH_MAX];
        let length = if name == 0 && flags & AT_EMPTY_PATH != 0 {
            0
        } else {
            pathname(name, &mut path, state.page_size)?
        };
        let stat = translate(state.root.stat(fd as i32, &mut path, length, flags)?)?;
        let address = usize::try_from(buffer).map_err(|_| Error::Linux(14))?;
        if !memory::check_guest_range(address, std::mem::size_of::<Stat>(), libc::PROT_WRITE) {
            return Err(Error::Linux(14));
        }
        unsafe { std::ptr::write_unaligned(address as *mut Stat, stat) };
        Ok(())
    })();
    match result {
        Ok(()) => Ok(0),
        Err(Error::Linux(error)) => Ok((-i64::from(error)) as u64),
        Err(Error::Unsupported(reason)) => Err(reason),
    }
}
