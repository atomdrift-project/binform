//! MIPS (32- and 64-bit, big- and little-endian) value tracking.
//!
//! Control flow comes from binform's MIPS decoder; this layer tracks the
//! constants and frame bytes a call or syscall sequence leaves (`lui`, `addiu`,
//! `ori`, `andi`, `xori`, `addu`/`or`/`subu`/shifts, and loads/stores).
//!
//! Linux MIPS syscalls use `syscall` (`(w & 0xfc00_003f) == 0x0000_000c`),
//! passing the syscall number in `$v0` (`r2`) and arguments in `$a0..$a3`
//! (`r4..r7`) on O32 (or `$a0..$a5` `r4..r9` on N64).

use super::state::{State, Val};
use super::{Step, Tracker, flow};
use crate::isa::{Decoder, Flow, sext, u32_at};
use crate::{Arch, Binary};

const SP: u32 = 29;
/// Caller-saved registers: `$at`, `$v0-$v1`, `$a0-$a3`, `$t0-$t9`, `$ra`.
const CLOBBERED: &[u32] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 24, 25, 31,
];

pub(crate) struct Mips<'a> {
    decoder: Decoder<'a>,
    code: &'a [u8],
    big: bool,
    wide: bool,
}

impl<'a> Mips<'a> {
    pub(crate) fn new(bin: &'a Binary<'_>, arch: Arch) -> Self {
        Self {
            decoder: Decoder::new(bin, arch),
            code: &[],
            big: arch.big_endian(),
            wide: arch.address_width() == 8,
        }
    }
}

impl<'a> Tracker<'a> for Mips<'a> {
    fn sp(&self) -> u32 {
        SP
    }

    fn pointer(&self) -> u8 {
        if self.wide { 8 } else { 4 }
    }

    fn begin(&mut self, code: &'a [u8], _start: u64, _go: bool) {
        self.code = code;
    }

    fn reset(&mut self) {
        self.decoder.reset();
    }

    fn step(&mut self, state: &mut State<'_>, at: usize, addr: u64) -> Step {
        let Some(bytes) = self.code.get(at..) else {
            return Step::stop(4);
        };
        let insn = self.decoder.decode(bytes, addr);
        let Some(w) = u32_at(bytes, 0, self.big) else {
            return Step::stop(insn.len);
        };
        // `syscall` (SPECIAL=0, funct=0x0c): number in $v0 (r2), args in $a0..$a3 (or $a0..$a5 on N64).
        if (w & 0xfc00_003f) == 0x0000_000c {
            let arg_end = if self.wide { 9 } else { 7 };
            let step = Step::syscall(
                4,
                zr(state, 2),
                (4..=arg_end).map(|r| state.value(r)).collect(),
            );
            state.clear(2);
            state.clear(3);
            state.clear(7); // $a3 carries the syscall error flag on MIPS.
            return step;
        }
        // Delay-slot instruction executes BEFORE a call transfers control.
        if insn.len == 8
            && matches!(
                insn.flow,
                Flow::Call(_) | Flow::CallSlot(_) | Flow::CallRegister(_) | Flow::CallIndirect
            )
            && let Some(slot) = u32_at(bytes, 4, self.big)
        {
            track(state, slot, self.wide);
        }
        let call_args: &[u32] = if self.wide {
            &[4, 5, 6, 7, 8, 9, 10, 11]
        } else {
            &[4, 5, 6, 7]
        };
        if let Some(step) = flow(state, &insn, call_args, CLOBBERED) {
            return step;
        }
        track(state, w, self.wide);
        Step::go(insn.len)
    }
}

fn zr(state: &State<'_>, r: u32) -> Val {
    if r == 0 { Val::Int(0) } else { state.get(r) }
}

fn set_zr(state: &mut State<'_>, r: u32, val: Val, wide: bool) {
    if r != 0 {
        state.set(r, if wide { val } else { val.low32() });
    }
}

fn track(state: &mut State<'_>, w: u32, wide: bool) {
    let op = w >> 26;
    let rs = (w >> 21) & 0x1f;
    let rt = (w >> 16) & 0x1f;
    let rd = (w >> 11) & 0x1f;
    let shamt = (w >> 6) & 0x1f;
    let funct = w & 0x3f;
    let imm_u = u64::from(w & 0xffff);
    let imm_s = sext(imm_u, 16);

    match op {
        // SPECIAL
        0x00 => {
            let a = zr(state, rs);
            let b = zr(state, rt);
            let res = match (funct, a, b) {
                // sll (including nop when w == 0)
                (0x00, _, Val::Int(y)) => {
                    if w == 0 {
                        return;
                    }
                    Val::Int(y.wrapping_shl(shamt))
                }
                // srl
                (0x02, _, Val::Int(y)) => Val::Int((y & 0xffff_ffff).wrapping_shr(shamt)),
                // sra
                (0x03, _, Val::Int(y)) => Val::Int(sext(y, 32).wrapping_shr(shamt).cast_unsigned()),
                // add / addu / daddu
                (0x20 | 0x21 | 0x2d, Val::Int(x), Val::Int(y)) => Val::Int(x.wrapping_add(y)),
                (0x20 | 0x21 | 0x2d, Val::Stack(o), Val::Int(y)) => {
                    Val::Stack(o.wrapping_add(y as i64))
                }
                (0x20 | 0x21 | 0x2d, Val::Int(x), Val::Stack(o)) => {
                    Val::Stack(o.wrapping_add(x as i64))
                }
                // sub / subu / dsubu
                (0x22 | 0x23 | 0x2f, Val::Int(x), Val::Int(y)) => Val::Int(x.wrapping_sub(y)),
                // and / or (including `move rd, rs`) / xor / nor
                (0x24, Val::Int(x), Val::Int(y)) => Val::Int(x & y),
                (0x25, Val::Int(x), Val::Int(y)) => Val::Int(x | y),
                (0x25, Val::Stack(o), Val::Int(0)) => Val::Stack(o),
                (0x25, Val::Int(0), Val::Stack(o)) => Val::Stack(o),
                (0x26, Val::Int(x), Val::Int(y)) => Val::Int(x ^ y),
                (0x27, Val::Int(x), Val::Int(y)) => Val::Int(!(x | y)),
                _ => Val::Unknown,
            };
            set_zr(state, rd, res, wide);
        }
        // addi / addiu / daddiu
        0x08 | 0x09 | 0x19 => {
            set_zr(state, rt, zr(state, rs).plus(imm_s), wide);
        }
        // andi
        0x0c => {
            let res = match zr(state, rs) {
                Val::Int(x) => Val::Int(x & imm_u),
                _ => Val::Unknown,
            };
            set_zr(state, rt, res, wide);
        }
        // ori
        0x0d => {
            let res = match zr(state, rs) {
                Val::Int(x) => Val::Int(x | imm_u),
                _ => Val::Unknown,
            };
            set_zr(state, rt, res, wide);
        }
        // xori
        0x0e => {
            let res = match zr(state, rs) {
                Val::Int(x) => Val::Int(x ^ imm_u),
                _ => Val::Unknown,
            };
            set_zr(state, rt, res, wide);
        }
        // lui: rt = sext(imm16 << 16)
        0x0f => {
            let v = sext(imm_u << 16, 32) as u64;
            set_zr(state, rt, Val::Int(v), wide);
        }
        // lb / lh / lw / lbu / lhu / ld
        0x20 | 0x21 | 0x23 | 0x24 | 0x25 | 0x37 => {
            let (width, signed) = match op {
                0x20 => (1, true),
                0x24 => (1, false),
                0x21 => (2, true),
                0x25 => (2, false),
                0x23 => (4, true),
                0x37 if wide => (8, false),
                _ => {
                    set_zr(state, rt, Val::Unknown, wide);
                    return;
                }
            };
            let raw = match zr(state, rs).plus(imm_s) {
                Val::Stack(off) => state.load(off, width),
                Val::Int(a) => state.read(a, width),
                Val::Unknown => Val::Unknown,
            };
            let val = match raw {
                Val::Int(v) if signed && width < 8 => {
                    Val::Int(sext(v, u32::from(width) * 8) as u64)
                }
                other => other,
            };
            set_zr(state, rt, val, wide);
        }
        // sb / sh / sw / sd
        0x28 | 0x29 | 0x2b | 0x3f => {
            let width = match op {
                0x28 => 1,
                0x29 => 2,
                0x2b => 4,
                0x3f if wide => 8,
                _ => return,
            };
            if let Val::Stack(off) = zr(state, rs).plus(imm_s) {
                state.store(off, zr(state, rt), width);
            }
        }
        // Branches / jumps do not write GPRs
        0x01..=0x07 | 0x14..=0x17 => {}
        _ => set_zr(state, rt, Val::Unknown, wide),
    }
}
