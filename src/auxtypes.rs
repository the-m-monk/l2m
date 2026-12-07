use crate::user::elfldr::Mapping;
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
    pub executable: LoadedElf,
    pub interpreter: Option<LoadedElf>,
    pub stack: InitialStack,
    pub registers: Arm64Registers,
    pub initial_brk: usize,
    pub page_size: usize,
}

pub struct LoadedElf {
    pub path: PathBuf,
    pub elf: Vec<u8>,
    pub breakpoints: Vec<Breakpoint>,
    pub mapping: Mapping,
    pub load_bias: usize,
    pub entry: usize,
    pub program_headers: usize,
    pub program_header_size: usize,
    pub program_header_count: usize,
    pub segments: Vec<LoadedSegment>,
}

pub struct LoadedSegment {
    pub address: usize,
    pub memory_size: usize,
    pub file_offset: usize,
    pub file_size: usize,
    pub flags: u32,
}

pub struct InitialStack {
    pub mapping: Mapping,
    pub pointer: usize,
    pub argv: Vec<usize>,
    pub envp: Vec<usize>,
    pub auxv: Vec<(usize, usize)>,
}

#[repr(C)]
pub struct Arm64Registers {
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    pub tpidr_el0: u64,
    pub v: [u128; 32],
    pub fpcr: u32,
    pub fpsr: u32,
}

#[derive(Clone)]
pub struct Breakpoint {
    pub address: u64,
    pub runtime_address: Option<usize>,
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
