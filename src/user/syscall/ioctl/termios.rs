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

fn baud(speed: libc::speed_t) -> Result<u32, &'static str> {
    const RATES: [libc::speed_t; 31] = [
        0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600,
        115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000,
        2500000, 3000000, 3500000, 4000000,
    ];
    match RATES.iter().position(|rate| *rate == speed) {
        Some(index @ 0..=15) => Ok(index as u32),
        Some(index) => Ok(0x1000 | (index as u32 - 15)),
        None => Err("TCGETS: native baud rate has no Linux encoding"),
    }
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
