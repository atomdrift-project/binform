//! x86 and x86-64 value tracking. iced decodes the instruction; this layer
//! records the constants, addresses and stack stores a call or syscall
//! sequence leaves, and reads the argument registers at the site.
//!
//! On x86-64 a call's arguments are where its [`Convention`] puts them, and
//! a `syscall`'s number is in `rax` and its arguments in `rdi`, `rsi`,
//! `rdx`, `r10`, `r8`, `r9`. 32-bit code passes call arguments
//! on the stack, so only an `int 0x80` syscall (number in `eax`, arguments
//! in `ebx`, `ecx`, `edx`, `esi`, `edi`, `ebp`) resolves its arguments.
//!
//! Registers are numbered as iced orders the 64-bit ones, `rax` to `r15`.

use super::state::{State, Val};
use super::{RawTarget, Site, Step, Tracker, known};
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic,
    OpAccess, OpKind, Register,
};

/// The general registers, in iced's order.
const AX: u32 = 0;
const CX: u32 = 1;
const DX: u32 = 2;
const BX: u32 = 3;
const SP: u32 = 4;
const BP: u32 = 5;
const SI: u32 = 6;
const DI: u32 = 7;

/// Where a call's arguments are, and which registers it may change.
#[derive(Clone, Copy)]
pub(crate) struct Convention {
    args: &'static [u32],
    clobbered: &'static [u32],
}

impl Convention {
    /// 32-bit code passes arguments on the stack, which is not modelled.
    pub(crate) const STACK: Self = Self {
        args: &[],
        clobbered: Self::SYSV.clobbered,
    };
    /// Unix: `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`.
    pub(crate) const SYSV: Self = Self {
        args: &[DI, SI, DX, CX, 8, 9],
        clobbered: &[AX, CX, DX, SI, DI, 8, 9, 10, 11],
    };
    /// Windows and UEFI: `rcx`, `rdx`, `r8`, `r9`. `rsi` and `rdi` survive
    /// a call.
    pub(crate) const WINDOWS: Self = Self {
        args: &[CX, DX, 8, 9],
        clobbered: &[AX, CX, DX, 8, 9, 10, 11],
    };
    /// Go from 1.18 on: `rax`, `rbx`, `rcx`, `rdi`, `rsi`, `r8` to `r11`.
    /// Only the stack and frame pointers survive a call.
    const GO: Self = Self {
        args: &[AX, BX, CX, DI, SI, 8, 9, 10, 11],
        clobbered: &[AX, CX, DX, BX, SI, DI, 8, 9, 10, 11, 12, 13, 14, 15],
    };
}

pub(crate) struct X86<'a> {
    bitness: u32,
    /// The convention of the binary's platform, and that of the function
    /// being walked.
    platform: Convention,
    convention: Convention,
    mode: Mode,
    /// Decodes the code being walked.
    decoder: Option<Decoder<'a>>,
    info: InstructionInfoFactory,
}

impl X86<'_> {
    pub(crate) fn new(bitness: u32, platform: Convention) -> Self {
        Self {
            bitness,
            platform,
            convention: platform,
            mode: Mode {
                full: if bitness == 64 { 8 } else { 4 },
            },
            decoder: None,
            info: InstructionInfoFactory::new(),
        }
    }
}

impl<'a> Tracker<'a> for X86<'a> {
    fn sp(&self) -> u32 {
        SP
    }

    fn pointer(&self) -> u8 {
        if self.bitness == 64 { 8 } else { 4 }
    }

    fn begin(&mut self, code: &'a [u8], start: u64, go: bool) {
        self.convention = if go && self.bitness == 64 {
            Convention::GO
        } else {
            self.platform
        };
        self.decoder = Some(Decoder::with_ip(
            self.bitness,
            code,
            start,
            DecoderOptions::NONE,
        ));
    }

    fn reset(&mut self) {}

    fn step(&mut self, state: &mut State<'_>, at: usize, addr: u64) -> Step {
        use Register::{EAX, RAX};
        let Some(decoder) = self.decoder.as_mut() else {
            return Step::stop(1);
        };
        if decoder.set_position(at).is_err() {
            return Step::stop(1);
        }
        decoder.set_ip(addr);
        let insn = decoder.decode();
        let len = u32::try_from(insn.len()).unwrap_or(1);
        if insn.is_invalid() {
            return Step::stop(len);
        }
        let mode = self.mode;

        // A syscall reads the registers as they stand: its number register,
        // then its argument registers.
        let syscall = match insn.code() {
            Code::Syscall if self.bitness == 64 => Some((RAX, [DI, SI, DX, 10, 8, 9])),
            Code::Int_imm8 if insn.immediate8() == 0x80 => Some((EAX, [BX, CX, DX, SI, DI, BP])),
            _ => None,
        };
        if let Some((nr, args)) = syscall {
            let args = known(state, &args);
            let step = Step::syscall(len, mode.reg(state, nr), args);
            // The kernel returns in the number register; `syscall` itself
            // leaves the return address in rcx and the flags in r11.
            mode.set(state, nr, Val::Unknown);
            if insn.code() == Code::Syscall {
                mode.set(state, Register::RCX, Val::Unknown);
                mode.set(state, Register::R11, Val::Unknown);
            }
            return step;
        }

        match insn.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => {
                let raw = match insn.op0_kind() {
                    OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                        RawTarget::Call(insn.near_branch_target())
                    }
                    // `call [rip+disp]`: an import's GOT entry, or some
                    // other pointer.
                    OpKind::Memory if insn.is_ip_rel_memory_operand() => {
                        RawTarget::Slot(insn.ip_rel_memory_address())
                    }
                    _ => RawTarget::Indirect,
                };
                let args = known(state, self.convention.args);
                // What the callee may change: registers, and its own frame
                // below the stack pointer.
                for &r in self.convention.clobbered {
                    state.clear(r);
                }
                state.forget_below_sp();
                Step::site(len, Site { raw, args })
            }
            FlowControl::UnconditionalBranch
            | FlowControl::IndirectBranch
            | FlowControl::Return
            | FlowControl::Exception => Step::stop(len),
            FlowControl::ConditionalBranch => {
                // `loop` and its kin count rcx down.
                if matches!(
                    insn.mnemonic(),
                    Mnemonic::Loop | Mnemonic::Loope | Mnemonic::Loopne
                ) {
                    mode.set(state, Register::RCX, Val::Unknown);
                }
                Step::go(len)
            }
            _ => {
                self.track(state, &insn);
                Step::go(len)
            }
        }
    }
}

impl X86<'_> {
    /// Model one data instruction's effect on the tracked registers and
    /// frame.
    fn track(&mut self, state: &mut State<'_>, insn: &Instruction) {
        let mode = self.mode;
        let dst = insn.op0_register();
        let increment = insn.stack_pointer_increment();
        match insn.mnemonic() {
            Mnemonic::Mov if insn.op0_kind() == OpKind::Register => {
                let value = mode.operand(state, insn, 1);
                mode.set(state, dst, value);
            }
            Mnemonic::Mov if insn.op0_kind() == OpKind::Memory => {
                let value = mode.operand(state, insn, 1);
                if let Some(off) = mode.frame_offset(state, insn) {
                    state.store(off, value, mem_width(insn));
                } else if matches!(mode.reg(state, insn.memory_base()), Val::Stack(_)) {
                    // Into the frame, at an offset an index register picks.
                    state.forget_frame();
                }
            }
            Mnemonic::Lea => {
                let value = if insn.is_ip_rel_memory_operand() {
                    Val::Int(insn.ip_rel_memory_address())
                } else {
                    mode.frame_offset(state, insn)
                        .map_or(Val::Unknown, Val::Stack)
                };
                mode.set(state, dst, value);
            }
            // `xor r, r` is a zeroing idiom.
            Mnemonic::Xor if insn.op1_kind() == OpKind::Register && dst == insn.op1_register() => {
                mode.set(state, dst, Val::Int(0));
            }
            Mnemonic::Push if increment < 0 => {
                let value = mode.operand(state, insn, 0);
                let sp = state.get(SP).plus(i64::from(increment));
                state.set(SP, sp);
                if let Val::Stack(off) = sp {
                    state.store(off, value, width(increment));
                }
            }
            Mnemonic::Pop if insn.op0_kind() == OpKind::Register => {
                let sp = state.get(SP);
                let value = match sp {
                    Val::Stack(off) => state.load(off, width(increment)),
                    _ => Val::Unknown,
                };
                state.set(SP, sp.plus(i64::from(increment)));
                mode.set(state, dst, value);
            }
            // `sub`/`add rsp, imm` moves the stack pointer.
            Mnemonic::Sub | Mnemonic::Add
                if reg_index(dst) == Some(SP)
                    && dst.size() == mode.full
                    && is_immediate(insn.op1_kind()) =>
            {
                let delta = insn.try_immediate(1).map_or(0, |imm| mode.signed(imm));
                let delta = if insn.mnemonic() == Mnemonic::Sub {
                    delta.wrapping_neg()
                } else {
                    delta
                };
                state.set(SP, state.get(SP).plus(delta));
            }
            _ => self.clobber(state, insn),
        }
    }

    /// Clear every register an unmodelled instruction writes, and forget the
    /// frame bytes it writes.
    fn clobber(&mut self, state: &mut State<'_>, insn: &Instruction) {
        let mode = self.mode;
        let writes = |access: OpAccess| {
            matches!(
                access,
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
        };
        let info = self.info.info(insn);
        for used in info
            .used_memory()
            .iter()
            .filter(|used| writes(used.access()))
        {
            let Val::Stack(base) = mode.reg(state, used.base()) else {
                continue;
            };
            let width = u16::try_from(used.memory_size().size()).unwrap_or(0);
            if used.index() == Register::None && width != 0 && !insn.has_rep_prefix() {
                state.forget(base.wrapping_add(mode.signed(used.displacement())), width);
            } else {
                state.forget_frame();
            }
        }
        for used in info
            .used_registers()
            .iter()
            .filter(|used| writes(used.access()))
        {
            if let Some(r) = reg_index(used.register()) {
                state.clear(r);
            }
        }
    }
}

/// The register width of the code: how wide a full register is, and so how
/// reads and writes of narrower ones behave.
#[derive(Clone, Copy)]
struct Mode {
    /// Bytes in a full-width register: 8, or 4 in 32-bit code.
    full: usize,
}

impl Mode {
    /// What a read of `register` gives: the whole value for a full-width
    /// read, the low half of a constant for a 32-bit read of a 64-bit
    /// register, and nothing known for a narrower one.
    fn reg(self, state: &State<'_>, register: Register) -> Val {
        let Some(r) = reg_index(register) else {
            return Val::Unknown;
        };
        match (state.get(r), register.size()) {
            (v, size) if size == self.full => v,
            (v @ Val::Int(_), 4) => v.low32(),
            _ => Val::Unknown,
        }
    }

    /// Write `value` to `register`. A 32-bit write zero-extends to the full
    /// 64-bit register; a narrower one leaves a value the model cannot tell.
    fn set(self, state: &mut State<'_>, register: Register, value: Val) {
        let Some(r) = reg_index(register) else {
            return;
        };
        let value = match (value, register.size()) {
            (v, size) if size == self.full => v,
            (v @ Val::Int(_), 4) => v.low32(),
            _ => Val::Unknown,
        };
        state.set(r, value);
    }

    /// The value operand `n` of `insn` reads: a register, an immediate, or
    /// a load from the frame.
    fn operand(self, state: &State<'_>, insn: &Instruction, n: u32) -> Val {
        match insn.op_kind(n) {
            OpKind::Register => self.reg(state, insn.op_register(n)),
            OpKind::Memory => self
                .frame_offset(state, insn)
                .map_or(Val::Unknown, |off| state.load(off, mem_width(insn))),
            k if is_immediate(k) => insn.try_immediate(n).map_or(Val::Unknown, Val::Int),
            _ => Val::Unknown,
        }
    }

    /// The frame offset a memory operand addresses, when its base register
    /// holds a stack pointer and it has no index: `[rsp±n]`, or `[rbp±n]` in
    /// a frame.
    fn frame_offset(self, state: &State<'_>, insn: &Instruction) -> Option<i64> {
        if insn.memory_index() != Register::None {
            return None;
        }
        let Val::Stack(base) = self.reg(state, insn.memory_base()) else {
            return None;
        };
        Some(base.wrapping_add(self.signed(insn.memory_displacement64())))
    }

    /// A displacement or immediate as a signed value of the register width:
    /// in 32-bit code, `0xffff_fff0` is -16.
    fn signed(self, v: u64) -> i64 {
        if self.full == 8 {
            v.cast_signed()
        } else {
            crate::isa::sext(v, 32)
        }
    }
}

/// The model's number for a general register, by its full-width form.
fn reg_index(register: Register) -> Option<u32> {
    let full = register.full_register();
    (Register::RAX <= full && full <= Register::R15)
        .then(|| (full as u32).wrapping_sub(Register::RAX as u32))
}

/// The bytes a push or pop that moves the stack pointer by `increment`
/// moves.
fn width(increment: i32) -> u8 {
    u8::try_from(increment.unsigned_abs()).unwrap_or(0)
}

/// The bytes a memory operand covers.
fn mem_width(insn: &Instruction) -> u8 {
    u8::try_from(insn.memory_size().size()).unwrap_or(0)
}

/// Whether an operand is an immediate.
fn is_immediate(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}
