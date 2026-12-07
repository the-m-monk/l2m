use super::svcpatch;
use crate::auxtypes::ElfContext;
use std::{
    collections::VecDeque,
    fs, io,
    path::{Component, Path, PathBuf},
};

pub fn load(prefix: &Path, path: &Path) -> io::Result<ElfContext> {
    let path = resolve(prefix, path)?;
    let patched = svcpatch::patch(&path)?;
    Ok(ElfContext {
        path,
        elf: patched.elf,
        breakpoints: patched.breakpoints,
    })
}

fn resolve(prefix: &Path, path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ELF path must be absolute within the rootfs",
        ));
    }

    let root = prefix.canonicalize()?;
    let mut resolved = root.clone();
    let mut pending: VecDeque<_> = path
        .components()
        .map(|component| component.as_os_str().to_owned())
        .collect();
    let mut symlinks = 0;

    while let Some(part) = pending.pop_front() {
        match Path::new(&part).components().next().unwrap() {
            Component::RootDir => resolved.clone_from(&root),
            Component::CurDir => {}
            Component::ParentDir => {
                if resolved != root {
                    resolved.pop();
                }
            }
            Component::Normal(_) => {
                resolved.push(&part);
                if fs::symlink_metadata(&resolved)?.file_type().is_symlink() {
                    symlinks += 1;
                    if symlinks > 40 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Too many symlinks resolving ELF path within the rootfs",
                        ));
                    }
                    let target = fs::read_link(&resolved)?;
                    resolved.pop();
                    for component in target.components().rev() {
                        pending.push_front(component.as_os_str().to_owned());
                    }
                }
            }
            Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Unsupported rootfs path prefix",
                ));
            }
        }
    }

    Ok(resolved)
}
