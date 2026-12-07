use std::{fs, io, path::Path};

pub fn patch(path: &Path) -> io::Result<Vec<u8>> {
    let elf = fs::read(path)?;
    // TODO: Patch SVC instructions in the raw ELF before returning its bytes.
    Ok(elf)
}
