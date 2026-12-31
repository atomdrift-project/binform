//! RISC-V (RV32 and RV64, with the C compressed extension) value tracking.
//!
//! Control flow comes from binform's RISC-V decoder; this layer tracks the
//! constants and frame bytes a call or syscall sequence builds (`lui`, `auipc`,
//! `addi`/`ori`/`xori`/`andi`/shifts, register arithmetic, loads/stores, and
//! their 16-bit compressed forms).
//!
//! The Linux RISC-V syscall ABI passes the syscall number in `a7` (`x17`) and
//! arguments in `a0..a5` (`x10..x15`), invoked via `ecall` (`0x0000_0073`).
//! Function calls pass arguments in `a0..a7` (`x10..x17`).

use super::state::{State, Val};
use super::{Step, Tracker, flow};
use crate::isa::{Decoder, sext, u16_at, u32_at};
use crate::{Arch, Binary};

const SP: u32 = 2;
/// Caller-saved registers: `ra`, `t0..t2`, `a0..a7`, `t3..t6`.
const CLOBBERED: &[u32] = &[1, 5, 6, 7, 10, 11, 12, 13, 14, 15, 16, 17, 28, 29, 30, 31];

pub(crate) struct RiscV<'a> {
    decoder: Decoder<'a>,
    code: &'a [u8],
    wide: bool,
}

impl<'a> RiscV<'a> {
    pub(crate) fn new(bin: &'a Binary<'_>, arch: Arch) -> Self {
        Self {
            decoder: Decoder::new(bin, arch),
            code: &[],
            wide: arch == Arch::RiscV64,
        }
    }

    fn wrap(&self, val: Val) -> Val {
        if self.wide { val } else { val.low32() }
    }
}

impl<'a> Tracker<'a> for RiscV<'a> {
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
            return Step::stop(2);
        };
        let insn = self.decoder.decode(bytes, addr);
        // `ecall` (`0x0000_0073`), Linux RISC-V syscall: number in a7 (x17),
        // arguments in a0..a5 (x10..x15).
        if insn.len == 4 && u32_at(bytes, 0, false) == Some(0x0000_0073) {
            let step = Step::syscall(
                4,
                zr(state, 17),
                (10..=15).map(|r| state.value(r)).collect(),
            );
            state.clear(10); // kernel returns in a0.
            return step;
        }
        if let Some(step) = flow(state, &insn, &[10, 11, 12, 13, 14, 15, 16, 17], CLOBBERED) {
            return step;
        }
        if insn.len == 2 {
            if let Some(half) = u16_at(bytes, 0, false) {
                track_compressed(state, half, self.wide);
            }
        } else if insn.len == 4
            && let Some(w) = u32_at(bytes, 0, false)
        {
            track_full(state, w, addr, self.wide);
        }
        let _ = self.wrap(Val::Unknown);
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

fn track_full(state: &mut State<'_>, w: u32, addr: u64, wide: bool) {
    let opcode = w & 0x7f;
    let rd = (w >> 7) & 0x1f;
    let funct3 = (w >> 12) & 0x7;
    let rs1 = (w >> 15) & 0x1f;
    let rs2 = (w >> 20) & 0x1f;
    let funct7 = w >> 25;

    match opcode {
        // LUI: rd = sext(imm[31:12] << 12)
        0x37 => {
            let imm = sext(u64::from(w & 0xffff_f000), 32);
            set_zr(state, rd, Val::Int(imm as u64), wide);
        }
        // AUIPC: rd = addr + sext(imm[31:12] << 12)
        0x17 => {
            let imm = sext(u64::from(w & 0xffff_f000), 32);
            set_zr(state, rd, Val::Int(addr.wrapping_add_signed(imm)), wide);
        }
        // OP-IMM: addi, ori, xori, andi, slli, srli, srai
        0x13 => {
            let imm = sext(u64::from(w >> 20), 12);
            let src = zr(state, rs1);
            let res = match funct3 {
                0 => src.plus(imm), // addi (including li/mv)
                4 => match src {
                    Val::Int(v) => Val::Int(v ^ (imm as u64)),
                    _ => Val::Unknown,
                },
                6 => match src {
                    Val::Int(v) => Val::Int(v | (imm as u64)),
                    _ => Val::Unknown,
                },
                7 => match src {
                    Val::Int(v) => Val::Int(v & (imm as u64)),
                    _ => Val::Unknown,
                },
                1 => {
                    let shamt = (w >> 20) & if wide { 0x3f } else { 0x1f };
                    match src {
                        Val::Int(v) => Val::Int(v.wrapping_shl(shamt)),
                        _ => Val::Unknown,
                    }
                }
                5 => {
                    let shamt = (w >> 20) & if wide { 0x3f } else { 0x1f };
                    match src {
                        Val::Int(v) if (w & 0x4000_0000) == 0 => Val::Int(v.wrapping_shr(shamt)),
                        Val::Int(v) => Val::Int(((v as i64).wrapping_shr(shamt)) as u64),
                        _ => Val::Unknown,
                    }
                }
                _ => Val::Unknown,
            };
            set_zr(state, rd, res, wide);
        }
        // OP-IMM-32 (RV64): addiw, slliw, srliw, sraiw
        0x1b if wide => {
            let imm = sext(u64::from(w >> 20), 12);
            let res = match (funct3, zr(state, rs1)) {
                (0, Val::Int(v)) => {
                    Val::Int(sext(v.wrapping_add_signed(imm) & 0xffff_ffff, 32) as u64)
                }
                (1, Val::Int(v)) => {
                    let shamt = (w >> 20) & 0x1f;
                    Val::Int(sext(v.wrapping_shl(shamt), 32).cast_unsigned())
                }
                (5, Val::Int(v)) => {
                    let shamt = (w >> 20) & 0x1f;
                    let shifted = if (w & 0x4000_0000) == 0 {
                        sext((v & 0xffff_ffff).wrapping_shr(shamt), 32)
                    } else {
                        sext(v, 32).wrapping_shr(shamt)
                    };
                    Val::Int(shifted.cast_unsigned())
                }
                _ => Val::Unknown,
            };
            set_zr(state, rd, res, wide);
        }
        // OP: add, sub, xor, or, and
        0x33 if funct7 == 0x00 || funct7 == 0x20 => {
            let a = zr(state, rs1);
            let b = zr(state, rs2);
            let res = match (funct3, funct7, a, b) {
                (0, 0x00, Val::Int(x), Val::Int(y)) => Val::Int(x.wrapping_add(y)),
                (0, 0x00, Val::Stack(o), Val::Int(y)) => Val::Stack(o.wrapping_add(y as i64)),
                (0, 0x00, Val::Int(x), Val::Stack(o)) => Val::Stack(o.wrapping_add(x as i64)),
                (0, 0x20, Val::Int(x), Val::Int(y)) => Val::Int(x.wrapping_sub(y)),
                (4, 0x00, Val::Int(x), Val::Int(y)) => Val::Int(x ^ y),
                (6, 0x00, Val::Int(x), Val::Int(y)) => Val::Int(x | y),
                (7, 0x00, Val::Int(x), Val::Int(y)) => Val::Int(x & y),
                _ => Val::Unknown,
            };
            set_zr(state, rd, res, wide);
        }
        // LOAD: lb/lh/lw/ld/lbu/lhu/lwu
        0x03 => {
            let imm = sext(u64::from(w >> 20), 12);
            let width = match funct3 & 3 {
                0 => 1,
                1 => 2,
                2 => 4,
                3 if wide => 8,
                _ => {
                    set_zr(state, rd, Val::Unknown, wide);
                    return;
                }
            };
            let signed = funct3 < 4 && width < 8;
            let raw = match zr(state, rs1).plus(imm) {
                Val::Stack(off) => state.load(off, width),
                Val::Int(a) => state.read(a, width),
                Val::Unknown => Val::Unknown,
            };
            let val = match raw {
                Val::Int(v) if signed => Val::Int(sext(v, u32::from(width) * 8) as u64),
                other => other,
            };
            set_zr(state, rd, val, wide);
        }
        // STORE: sb/sh/sw/sd
        0x23 => {
            let imm_u = ((w >> 7) & 0x1f) | (((w >> 25) & 0x7f) << 5);
            let imm = sext(u64::from(imm_u), 12);
            let width = match funct3 {
                0 => 1,
                1 => 2,
                2 => 4,
                3 if wide => 8,
                _ => return,
            };
            if let Val::Stack(off) = zr(state, rs1).plus(imm) {
                state.store(off, zr(state, rs2), width);
            }
        }
        // Branches / fences / system without rd write
        0x63 | 0x0f | 0x73 => {}
        // Anything else that writes rd
        _ => set_zr(state, rd, Val::Unknown, wide),
    }
}

fn track_compressed(state: &mut State<'_>, h: u16, wide: bool) {
    let q = h & 3;
    let f3 = (h >> 13) & 7;
    match (q, f3) {
        // C.ADDI4SPN: rd' = sp + nzuimm
        (0, 0) => {
            let rd = 8 + u32::from((h >> 2) & 7);
            let imm = (u64::from((h >> 6) & 1) << 2)
                | (u64::from((h >> 5) & 1) << 3)
                | (u64::from((h >> 11) & 3) << 4)
                | (u64::from((h >> 7) & 0xf) << 6);
            if imm != 0 {
                set_zr(state, rd, zr(state, SP).plus(imm as i64), wide);
            }
        }
        // C.LW / C.LD
        (0, 2) | (0, 3) => {
            let rd = 8 + u32::from((h >> 2) & 7);
            let rs1 = 8 + u32::from((h >> 7) & 7);
            let (width, imm) = if f3 == 2 {
                (
                    4,
                    (u64::from((h >> 6) & 1) << 2)
                        | (u64::from((h >> 10) & 7) << 3)
                        | (u64::from((h >> 5) & 1) << 6),
                )
            } else {
                (
                    8,
                    (u64::from((h >> 10) & 7) << 3) | (u64::from((h >> 5) & 3) << 6),
                )
            };
            let raw = match zr(state, rs1).plus(imm as i64) {
                Val::Stack(off) => state.load(off, width),
                Val::Int(a) => state.read(a, width),
                Val::Unknown => Val::Unknown,
            };
            set_zr(state, rd, raw, wide);
        }
        // C.SW / C.SD
        (0, 6) | (0, 7) => {
            let rs2 = 8 + u32::from((h >> 2) & 7);
            let rs1 = 8 + u32::from((h >> 7) & 7);
            let (width, imm) = if f3 == 6 {
                (
                    4,
                    (u64::from((h >> 6) & 1) << 2)
                        | (u64::from((h >> 10) & 7) << 3)
                        | (u64::from((h >> 5) & 1) << 6),
                )
            } else {
                (
                    8,
                    (u64::from((h >> 10) & 7) << 3) | (u64::from((h >> 5) & 3) << 6),
                )
            };
            if let Val::Stack(off) = zr(state, rs1).plus(imm as i64) {
                state.store(off, zr(state, rs2), width);
            }
        }
        // C.ADDI / C.ADDIW
        (1, 0) | (1, 1) => {
            let rd = u32::from((h >> 7) & 0x1f);
            let imm_u = u64::from((h >> 2) & 0x1f) | (u64::from((h >> 12) & 1) << 5);
            let imm = sext(imm_u, 6);
            if rd != 0 {
                let v = if f3 == 1 && wide {
                    match zr(state, rd) {
                        Val::Int(x) => {
                            Val::Int(sext(x.wrapping_add_signed(imm) & 0xffff_ffff, 32) as u64)
                        }
                        _ => Val::Unknown,
                    }
                } else {
                    zr(state, rd).plus(imm)
                };
                set_zr(state, rd, v, wide);
            }
        }
        // C.LI: rd = sext(imm6)
        (1, 2) => {
            let rd = u32::from((h >> 7) & 0x1f);
            let imm_u = u64::from((h >> 2) & 0x1f) | (u64::from((h >> 12) & 1) << 5);
            let imm = sext(imm_u, 6);
            set_zr(state, rd, Val::Int(imm as u64), wide);
        }
        // C.ADDI16SP (rd == 2) / C.LUI (rd != 0, 2)
        (1, 3) => {
            let rd = u32::from((h >> 7) & 0x1f);
            if rd == SP {
                let imm_u = (u64::from((h >> 6) & 1) << 4)
                    | (u64::from((h >> 2) & 1) << 5)
                    | (u64::from((h >> 5) & 1) << 6)
                    | (u64::from((h >> 3) & 3) << 7)
                    | (u64::from((h >> 12) & 1) << 9);
                let imm = sext(imm_u, 10);
                set_zr(state, SP, zr(state, SP).plus(imm), wide);
            } else if rd != 0 {
                let imm_u = (u64::from((h >> 2) & 0x1f) << 12) | (u64::from((h >> 12) & 1) << 17);
                let imm = sext(imm_u, 18);
                set_zr(state, rd, Val::Int(imm as u64), wide);
            }
        }
        // C.SRLI / C.SRAI / C.ANDI / C.SUB / C.XOR / C.OR / C.AND
        (1, 4) => {
            let rd = 8 + u32::from((h >> 7) & 7);
            let sub = (h >> 10) & 3;
            let res = match sub {
                0 | 1 => {
                    let shamt = u32::from((h >> 2) & 0x1f) | (u32::from((h >> 12) & 1) << 5);
                    match zr(state, rd) {
                        Val::Int(v) if sub == 0 => Val::Int(v.wrapping_shr(shamt)),
                        Val::Int(v) => Val::Int(((v as i64).wrapping_shr(shamt)) as u64),
                        _ => Val::Unknown,
                    }
                }
                2 => {
                    let imm_u = u64::from((h >> 2) & 0x1f) | (u64::from((h >> 12) & 1) << 5);
                    let imm = sext(imm_u, 6) as u64;
                    match zr(state, rd) {
                        Val::Int(v) => Val::Int(v & imm),
                        _ => Val::Unknown,
                    }
                }
                _ => {
                    let rs2 = 8 + u32::from((h >> 2) & 7);
                    let op = ((h >> 12) & 1) << 2 | ((h >> 5) & 3);
                    match (op, zr(state, rd), zr(state, rs2)) {
                        (0, Val::Int(a), Val::Int(b)) => Val::Int(a.wrapping_sub(b)),
                        (1, Val::Int(a), Val::Int(b)) => Val::Int(a ^ b),
                        (2, Val::Int(a), Val::Int(b)) => Val::Int(a | b),
                        (3, Val::Int(a), Val::Int(b)) => Val::Int(a & b),
                        _ => Val::Unknown,
                    }
                }
            };
            set_zr(state, rd, res, wide);
        }
        // C.SLLI
        (2, 0) => {
            let rd = u32::from((h >> 7) & 0x1f);
            let shamt = u32::from((h >> 2) & 0x1f) | (u32::from((h >> 12) & 1) << 5);
            if let Val::Int(v) = zr(state, rd) {
                set_zr(state, rd, Val::Int(v.wrapping_shl(shamt)), wide);
            } else {
                set_zr(state, rd, Val::Unknown, wide);
            }
        }
        // C.LWSP / C.LDSP
        (2, 2) | (2, 3) => {
            let rd = u32::from((h >> 7) & 0x1f);
            let (width, imm) = if f3 == 2 {
                (
                    4,
                    (u64::from((h >> 4) & 7) << 2)
                        | (u64::from((h >> 12) & 1) << 5)
                        | (u64::from((h >> 2) & 3) << 6),
                )
            } else {
                (
                    8,
                    (u64::from((h >> 5) & 3) << 3)
                        | (u64::from((h >> 12) & 1) << 5)
                        | (u64::from((h >> 2) & 7) << 6),
                )
            };
            let raw = match zr(state, SP).plus(imm as i64) {
                Val::Stack(off) => state.load(off, width),
                _ => Val::Unknown,
            };
            set_zr(state, rd, raw, wide);
        }
        // C.MV / C.ADD
        (2, 4) => {
            let rd = u32::from((h >> 7) & 0x1f);
            let rs2 = u32::from((h >> 2) & 0x1f);
            if rd != 0 && rs2 != 0 {
                if (h >> 12) & 1 == 0 {
                    set_zr(state, rd, zr(state, rs2), wide);
                } else {
                    let res = match (zr(state, rd), zr(state, rs2)) {
                        (Val::Int(a), Val::Int(b)) => Val::Int(a.wrapping_add(b)),
                        (Val::Stack(o), Val::Int(b)) => Val::Stack(o.wrapping_add(b as i64)),
                        (Val::Int(a), Val::Stack(o)) => Val::Stack(o.wrapping_add(a as i64)),
                        _ => Val::Unknown,
                    };
                    set_zr(state, rd, res, wide);
                }
            }
        }
        // C.SWSP / C.SDSP
        (2, 6) | (2, 7) => {
            let rs2 = u32::from((h >> 2) & 0x1f);
            let (width, imm) = if f3 == 6 {
                (
                    4,
                    (u64::from((h >> 9) & 0xf) << 2) | (u64::from((h >> 7) & 3) << 6),
                )
            } else {
                (
                    8,
                    (u64::from((h >> 10) & 7) << 3) | (u64::from((h >> 7) & 7) << 6),
                )
            };
            if let Val::Stack(off) = zr(state, SP).plus(imm as i64) {
                state.store(off, zr(state, rs2), width);
            }
        }
        _ => {}
    }
}
