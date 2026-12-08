use super::memory;
use nix::libc;

#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    input: u32,
    output: u32,
    control: u32,
    local: u32,
    line: u8,
    characters: [u8; 19],
}

const _: () = assert!(std::mem::size_of::<Termios>() == 36);

const INPUT: [(libc::tcflag_t, u32); 14] = [
    (libc::IGNBRK, 0x1),
    (libc::BRKINT, 0x2),
    (libc::IGNPAR, 0x4),
    (libc::PARMRK, 0x8),
    (libc::INPCK, 0x10),
    (libc::ISTRIP, 0x20),
    (libc::INLCR, 0x40),
    (libc::IGNCR, 0x80),
    (libc::ICRNL, 0x100),
    (libc::IXON, 0x400),
    (libc::IXANY, 0x800),
    (libc::IXOFF, 0x1000),
    (libc::IMAXBEL, 0x2000),
    (libc::IUTF8, 0x4000),
];

const OUTPUT: [(libc::tcflag_t, u32); 16] = [
    (libc::OPOST, 0x1),
    (libc::ONLCR, 0x4),
    (libc::OCRNL, 0x8),
    (libc::ONOCR, 0x10),
    (libc::ONLRET, 0x20),
    (libc::OFILL, 0x40),
    (libc::OFDEL, 0x80),
    (libc::NL1, 0x100),
    (libc::CR1, 0x200),
    (libc::CR2, 0x400),
    (libc::TAB1, 0x800),
    (libc::TAB2, 0x1000),
    (libc::OXTABS, 0x1800),
    (libc::BS1, 0x2000),
    (libc::VT1, 0x4000),
    (libc::FF1, 0x8000),
];

const CONTROL: [(libc::tcflag_t, u32); 6] = [
    (libc::CSTOPB, 0x40),
    (libc::CREAD, 0x80),
    (libc::PARENB, 0x100),
    (libc::PARODD, 0x200),
    (libc::HUPCL, 0x400),
    (libc::CLOCAL, 0x800),
];

const LOCAL: [(libc::tcflag_t, u32); 15] = [
    (libc::ISIG, 0x1),
    (libc::ICANON, 0x2),
    (libc::ECHO, 0x8),
    (libc::ECHOE, 0x10),
    (libc::ECHOK, 0x20),
    (libc::ECHONL, 0x40),
    (libc::NOFLSH, 0x80),
    (libc::TOSTOP, 0x100),
    (libc::ECHOCTL, 0x200),
    (libc::ECHOPRT, 0x400),
    (libc::ECHOKE, 0x800),
    (libc::FLUSHO, 0x1000),
    (libc::PENDIN, 0x4000),
    (libc::IEXTEN, 0x8000),
    (libc::EXTPROC, 0x10000),
];

const CHARACTERS: [(usize, usize); 16] = [
    (libc::VINTR, 0),
    (libc::VQUIT, 1),
    (libc::VERASE, 2),
    (libc::VKILL, 3),
    (libc::VEOF, 4),
    (libc::VTIME, 5),
    (libc::VMIN, 6),
    (libc::VSTART, 8),
    (libc::VSTOP, 9),
    (libc::VSUSP, 10),
    (libc::VEOL, 11),
    (libc::VREPRINT, 12),
    (libc::VDISCARD, 13),
    (libc::VWERASE, 14),
    (libc::VLNEXT, 15),
    (libc::VEOL2, 16),
];

fn flags(
    native: libc::tcflag_t,
    map: &[(libc::tcflag_t, u32)],
    error: &'static str,
) -> Result<u32, &'static str> {
    let mut known = 0;
    let mut guest = 0;
    for &(host, linux) in map {
        known |= host;
        if native & host != 0 {
            guest |= linux;
        }
    }
    if native & !known != 0 {
        Err(error)
    } else {
        Ok(guest)
    }
}

const RATES: [libc::speed_t; 31] = [
    0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600,
    115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000,
    3000000, 3500000, 4000000,
];

fn baud(speed: libc::speed_t) -> Result<u32, &'static str> {
    match RATES.iter().position(|rate| *rate == speed) {
        Some(index @ 0..=15) => Ok(index as u32),
        Some(index) => Ok(0x1000 | (index as u32 - 15)),
        None => Err("TCGETS: native baud rate has no Linux encoding"),
    }
}

fn native_flags(
    guest: u32,
    map: &[(libc::tcflag_t, u32)],
    fields: u32,
    error: &'static str,
) -> Result<libc::tcflag_t, &'static str> {
    let mut known = fields;
    let mut native = 0;
    for &(host, linux) in map {
        if linux & fields != 0 {
            continue;
        }
        known |= linux;
        if guest & linux != 0 {
            native |= host;
        }
    }
    if guest & !known != 0 {
        Err(error)
    } else {
        Ok(native)
    }
}

fn native_baud(code: u32) -> Result<libc::speed_t, &'static str> {
    if code & !0x100f != 0 || code == 0x1000 {
        return Err("TCSETS: unsupported Linux baud rate encoding");
    }
    let index = if code & 0x1000 != 0 {
        (code & 0xf) + 15
    } else {
        code
    };
    RATES
        .get(index as usize)
        .copied()
        .ok_or("TCSETS: unsupported Linux baud rate encoding")
}

fn apply(guest: &Termios, native: &mut libc::termios) -> Result<(), &'static str> {
    translate(native)?;
    if guest.line != 0 {
        return Err("TCSETS: unsupported Linux line discipline");
    }
    if guest.characters[7] != 0 || guest.characters[17..].iter().any(|byte| *byte != 0) {
        return Err("TCSETS: unsupported Linux control-character slots");
    }
    native.c_iflag = native_flags(
        guest.input,
        &INPUT,
        0,
        "TCSETS: unsupported Linux input flags",
    )?;
    native.c_oflag = native_flags(
        guest.output,
        &OUTPUT,
        0x1800,
        "TCSETS: unsupported Linux output flags",
    )?;
    native.c_oflag |= match guest.output & 0x1800 {
        0 => 0,
        0x800 => libc::TAB1,
        0x1000 => libc::TAB2,
        0x1800 => libc::OXTABS,
        _ => unreachable!(),
    };
    native.c_cflag = native_flags(
        guest.control,
        &CONTROL,
        0x900f_103f,
        "TCSETS: unsupported Linux control flags",
    )?;
    native.c_cflag |= match guest.control & 0x30 {
        0 => libc::CS5,
        0x10 => libc::CS6,
        0x20 => libc::CS7,
        0x30 => libc::CS8,
        _ => unreachable!(),
    };
    if guest.control & 0x8000_0000 != 0 {
        native.c_cflag |= libc::CRTSCTS;
    }
    native.c_ospeed = native_baud(guest.control & 0x100f)?;
    let input_baud = (guest.control >> 16) & 0x100f;
    native.c_ispeed = if input_baud == 0 {
        native.c_ospeed
    } else {
        native_baud(input_baud)?
    };
    native.c_lflag = (native.c_lflag & libc::NOKERNINFO)
        | native_flags(
            guest.local,
            &LOCAL,
            0,
            "TCSETS: unsupported Linux local flags",
        )?;
    for (host, linux) in CHARACTERS {
        let value = guest.characters[linux];
        native.c_cc[host] = if matches!(host, libc::VMIN | libc::VTIME) {
            value
        } else if value == 0 {
            libc::_POSIX_VDISABLE
        } else if value == libc::_POSIX_VDISABLE {
            return Err("TCSETS: active 0xff control characters have no Darwin representation");
        } else {
            value
        };
    }
    Ok(())
}

fn translate(native: &libc::termios) -> Result<Termios, &'static str> {
    let input = flags(
        native.c_iflag,
        &INPUT,
        "TCGETS: unsupported native input flags",
    )?;
    if native.c_oflag & libc::OXTABS != 0 && native.c_oflag & (libc::TAB1 | libc::TAB2) != 0 {
        return Err("TCGETS: conflicting native tab settings");
    }
    let output = flags(
        native.c_oflag,
        &OUTPUT,
        "TCGETS: unsupported native output flags",
    )?;
    let mut control = flags(
        native.c_cflag & !(libc::CSIZE | libc::CRTSCTS),
        &CONTROL,
        "TCGETS: unsupported native control flags",
    )?;
    control |= match native.c_cflag & libc::CSIZE {
        libc::CS5 => 0,
        libc::CS6 => 0x10,
        libc::CS7 => 0x20,
        libc::CS8 => 0x30,
        _ => return Err("TCGETS: unsupported native character size"),
    };
    match native.c_cflag & libc::CRTSCTS {
        0 => (),
        libc::CRTSCTS => control |= 0x8000_0000,
        _ => return Err("TCGETS: asymmetric native RTS/CTS flow control is unsupported"),
    }
    let output_speed = unsafe { libc::cfgetospeed(native) };
    let input_speed = unsafe { libc::cfgetispeed(native) };
    control |= baud(output_speed)?;
    if input_speed != 0 && input_speed != output_speed {
        control |= baud(input_speed)? << 16;
    }
    let local = flags(
        native.c_lflag & !libc::NOKERNINFO,
        &LOCAL,
        "TCGETS: unsupported native local flags",
    )?;
    let mut characters = [0; 19];
    for (host, linux) in CHARACTERS {
        let value = native.c_cc[host];
        characters[linux] = if matches!(host, libc::VMIN | libc::VTIME) {
            value
        } else if value == libc::_POSIX_VDISABLE {
            0
        } else if value == 0 {
            return Err("TCGETS: enabled NUL control characters have no Linux representation");
        } else {
            value
        };
    }
    Ok(Termios {
        input,
        output,
        control,
        local,
        line: 0,
        characters,
    })
}

pub(super) fn get(fd: libc::c_int, buffer: u64) -> Result<u64, &'static str> {
    let mut native = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut native) } != 0 {
        return super::native_error();
    }
    let mut discipline: libc::c_int = 0;
    if unsafe { libc::ioctl(fd, libc::TIOCGETD, &mut discipline) } < 0 {
        return super::native_error();
    }
    if discipline != 0 {
        return Err("TCGETS: unsupported native line discipline");
    }
    super::copy_result(buffer, translate(&native)?)
}

pub(super) fn set(fd: libc::c_int, buffer: u64) -> Result<u64, &'static str> {
    let mut native = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut native) } != 0 {
        return super::native_error();
    }
    let Ok(address) = usize::try_from(buffer) else {
        return Ok((-14_i64) as u64);
    };
    if !memory::check_guest_range(address, std::mem::size_of::<Termios>(), libc::PROT_READ) {
        return Ok((-14_i64) as u64);
    }
    let guest = unsafe { std::ptr::read_unaligned(address as *const Termios) };
    let mut discipline: libc::c_int = 0;
    if unsafe { libc::ioctl(fd, libc::TIOCGETD, &mut discipline) } < 0 {
        return super::native_error();
    }
    if discipline != 0 {
        return Err("TCSETS: unsupported native line discipline");
    }
    apply(&guest, &mut native)?;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &native) } != 0 {
        return super::native_error();
    }
    Ok(0)
}
