use std::{
    io,
    path::{Path, PathBuf},
};

pub struct GlobalState {
    pub stdargs: Vec<String>,
    pub config: toml::Table,
    pub prefix: PathBuf,
    pub elf_context: Option<ElfContext>,
}

pub struct ElfContext {
    pub path: PathBuf,
    pub elf: Vec<u8>,
    pub breakpoints: Vec<Breakpoint>,
}

pub struct Breakpoint {
    pub address: u64,
    pub file_offset: usize,
    pub original_instruction: [u8; 4],
    pub patched_instruction: [u8; 4],
}

impl GlobalState {
    pub fn socket_path(&self) -> io::Result<&Path> {
        let path = self
            .config
            .get("socket_path")
            .and_then(toml::Value::as_str)
            .map(Path::new)
            .filter(|path| path.is_absolute())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Config option 'socket_path' must be a string containing an absolute path",
                )
            })?;
        Ok(path)
    }
}
