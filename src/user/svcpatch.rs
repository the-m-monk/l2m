use crate::auxtypes::Breakpoint;
use object::{Architecture, BinaryFormat, Object, ObjectSection};
use std::{
    fs, io,
    ops::Range,
    path::Path,
    process::{Command, Stdio},
};

const BRK: [u8; 4] = 0xd420_0000_u32.to_le_bytes();

pub struct PatchedElf {
    pub elf: Vec<u8>,
    pub breakpoints: Vec<Breakpoint>,
}

struct Svc {
    address: u64,
    encoding: [u8; 4],
}

pub fn patch(path: &Path) -> io::Result<PatchedElf> {
    let mut elf = fs::read(path)?;
    let (text_address, text_range) = text_range(&elf)?;
    let args = [
        "--disassemble-all",
        "--section=.text",
        "--disassemble-zeroes",
    ];
    let output = match Command::new("llvm-objdump")
        .args(args)
        .arg(path)
        .stderr(Stdio::inherit())
        .output()
    {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Command::new("xcrun")
            .arg("llvm-objdump")
            .args(args)
            .arg(path)
            .stderr(Stdio::inherit())
            .output(),
        result => result,
    }?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "llvm-objdump failed for {}: {}",
            path.display(),
            output.status
        )));
    }
    let disassembly = String::from_utf8(output.stdout)
        .map_err(|error| invalid(format!("Invalid llvm-objdump output: {error}")))?;
    let mut breakpoints = Vec::new();
    for line in disassembly
        .lines()
        .filter(|line| line.split_whitespace().any(|field| field == "svc"))
    {
        let svc = parse_svc(line)?;
        let offset = svc
            .address
            .checked_sub(text_address)
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|offset| {
                offset
                    .checked_add(4)
                    .is_some_and(|end| end <= text_range.len())
            })
            .ok_or_else(|| invalid(format!("SVC address is outside .text: {line}")))?;
        let start = text_range.start + offset;
        let instruction = &mut elf[start..start + 4];
        if instruction != svc.encoding {
            return Err(invalid(format!("SVC bytes do not match the ELF: {line}")));
        }
        instruction.copy_from_slice(&BRK);
        breakpoints.push(Breakpoint {
            address: svc.address,
            runtime_address: None,
            file_offset: start,
            original_instruction: svc.encoding,
            patched_instruction: BRK,
        });
    }
    for index in 0..text_range.len() / 4 {
        let start = text_range.start + index * 4;
        let original_instruction: [u8; 4] = elf[start..start + 4].try_into().unwrap();
        let word = u32::from_le_bytes(original_instruction);
        if !matches!(word & !31, 0xd53b_d040 | 0xd51b_d040) {
            continue;
        }
        let address = text_address
            .checked_add((index * 4) as u64)
            .filter(|address| address % 4 == 0)
            .ok_or_else(|| invalid("Invalid TPIDR_EL0 instruction address"))?;
        elf[start..start + 4].copy_from_slice(&BRK);
        breakpoints.push(Breakpoint {
            address,
            runtime_address: None,
            file_offset: start,
            original_instruction,
            patched_instruction: BRK,
        });
    }
    Ok(PatchedElf { elf, breakpoints })
}

fn text_range(elf: &[u8]) -> io::Result<(u64, Range<usize>)> {
    let file =
        object::File::parse(elf).map_err(|error| invalid(format!("Cannot parse ELF: {error}")))?;
    if file.format() != BinaryFormat::Elf
        || file.architecture() != Architecture::Aarch64
        || !file.is_64()
        || !file.is_little_endian()
    {
        return Err(invalid("Expected a little-endian ARM64 ELF64 file"));
    }
    let text = file
        .section_by_name(".text")
        .ok_or_else(|| invalid("ELF has no .text section"))?;
    let (offset, size) = text
        .file_range()
        .filter(|(_, size)| *size == text.size())
        .ok_or_else(|| invalid("Unsupported .text file range"))?;
    let start = usize::try_from(offset).map_err(|_| invalid("Invalid .text offset"))?;
    let size = usize::try_from(size).map_err(|_| invalid("Invalid .text size"))?;
    let end = start
        .checked_add(size)
        .filter(|end| *end <= elf.len())
        .ok_or_else(|| invalid(".text extends beyond the ELF file"))?;
    Ok((text.address(), start..end))
}

fn parse_svc(line: &str) -> io::Result<Svc> {
    let malformed = || invalid(format!("Unsupported SVC disassembly: {line}"));
    let (address, instruction) = line.trim().split_once(':').ok_or_else(malformed)?;
    if address.is_empty() || !address.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(malformed());
    }
    let address = u64::from_str_radix(address, 16).map_err(|_| malformed())?;
    if address % 4 != 0 {
        return Err(malformed());
    }

    let fields: Vec<_> = instruction.split_whitespace().collect();
    let (encoding, operand) = match fields.as_slice() {
        [word, "svc", operand]
            if word.len() == 8 && word.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
        {
            let word = u32::from_str_radix(word, 16).map_err(|_| malformed())?;
            (word.to_le_bytes(), *operand)
        }
        [a, b, c, d, "svc", operand] => {
            let mut encoding = [0; 4];
            for (index, byte) in [a, b, c, d].into_iter().enumerate() {
                if byte.len() != 2 || !byte.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return Err(malformed());
                }
                encoding[index] = u8::from_str_radix(byte, 16).map_err(|_| malformed())?;
            }
            (encoding, *operand)
        }
        _ => return Err(malformed()),
    };
    let immediate = operand.strip_prefix('#').ok_or_else(malformed)?;
    let (digits, radix) = match immediate.strip_prefix("0x") {
        Some(digits) => (digits, 16),
        None => (immediate, 10),
    };
    if digits.is_empty()
        || !digits.bytes().all(|byte| match radix {
            16 => byte.is_ascii_hexdigit(),
            _ => byte.is_ascii_digit(),
        })
    {
        return Err(malformed());
    }
    let immediate = u16::from_str_radix(digits, radix).map_err(|_| malformed())?;
    let word = u32::from_le_bytes(encoding);
    if word != 0xd400_0001 | (u32::from(immediate) << 5) {
        return Err(malformed());
    }
    Ok(Svc { address, encoding })
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
