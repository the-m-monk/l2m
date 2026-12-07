use crate::auxtypes::ElfContext;
use std::io;

pub(super) unsafe fn enter(context: &ElfContext) -> io::Result<()> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    unsafe {
        restore(&context.registers)
    }
    #[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
    {
        let _ = context;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Guest handoff requires ARM64 macOS",
        ))
    }
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[unsafe(naked)]
unsafe extern "C" fn restore(_registers: *const crate::auxtypes::Arm64Registers) -> ! {
    std::arch::naked_asm!(
        "mov x17, x0",
        "ldr x9, [x17, #{tls}]",
        "msr tpidr_el0, x9",
        "ldr w9, [x17, #{fpcr}]",
        "msr fpcr, x9",
        "ldr w9, [x17, #{fpsr}]",
        "msr fpsr, x9",
        "ldr x9, [x17, #{pstate}]",
        "msr nzcv, x9",
        "ldp q0, q1, [x17, #{v} + 0]",
        "ldp q2, q3, [x17, #{v} + 32]",
        "ldp q4, q5, [x17, #{v} + 64]",
        "ldp q6, q7, [x17, #{v} + 96]",
        "ldp q8, q9, [x17, #{v} + 128]",
        "ldp q10, q11, [x17, #{v} + 160]",
        "ldp q12, q13, [x17, #{v} + 192]",
        "ldp q14, q15, [x17, #{v} + 224]",
        "ldp q16, q17, [x17, #{v} + 256]",
        "ldp q18, q19, [x17, #{v} + 288]",
        "ldp q20, q21, [x17, #{v} + 320]",
        "ldp q22, q23, [x17, #{v} + 352]",
        "ldp q24, q25, [x17, #{v} + 384]",
        "ldp q26, q27, [x17, #{v} + 416]",
        "ldp q28, q29, [x17, #{v} + 448]",
        "ldp q30, q31, [x17, #{v} + 480]",
        "ldr x9, [x17, #{sp}]",
        "mov sp, x9",
        "ldr x16, [x17, #{pc}]",
        "ldp x0, x1, [x17, #{x} + 0]",
        "ldp x2, x3, [x17, #{x} + 16]",
        "ldp x4, x5, [x17, #{x} + 32]",
        "ldp x6, x7, [x17, #{x} + 48]",
        "ldp x8, x9, [x17, #{x} + 64]",
        "ldp x10, x11, [x17, #{x} + 80]",
        "ldp x12, x13, [x17, #{x} + 96]",
        "ldp x14, x15, [x17, #{x} + 112]",
        "ldr x19, [x17, #{x} + 152]",
        "ldp x20, x21, [x17, #{x} + 160]",
        "ldp x22, x23, [x17, #{x} + 176]",
        "ldp x24, x25, [x17, #{x} + 192]",
        "ldp x26, x27, [x17, #{x} + 208]",
        "ldp x28, x29, [x17, #{x} + 224]",
        "ldr x30, [x17, #{x} + 240]",
        "ldr x17, [x17, #{x} + 136]",
        "br x16",
        x = const std::mem::offset_of!(crate::auxtypes::Arm64Registers, x),
        sp = const std::mem::offset_of!(crate::auxtypes::Arm64Registers, sp),
        pc = const std::mem::offset_of!(crate::auxtypes::Arm64Registers, pc),
        pstate = const std::mem::offset_of!(crate::auxtypes::Arm64Registers, pstate),
        tls = const std::mem::offset_of!(crate::auxtypes::Arm64Registers, tpidr_el0),
        v = const std::mem::offset_of!(crate::auxtypes::Arm64Registers, v),
        fpcr = const std::mem::offset_of!(crate::auxtypes::Arm64Registers, fpcr),
        fpsr = const std::mem::offset_of!(crate::auxtypes::Arm64Registers, fpsr),
    );
}
