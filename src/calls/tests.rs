//! Hand-assembled call sites: the few instructions that build an argument,
//! and what [`calls`](super::calls) recovers from them; then a call and a
//! syscall in real binaries from the fixture corpus.

#![allow(
    clippy::panic,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used
)]

use super::{Call, Shared, Target, Tight, Value, Walked, calls, calls_in_pieces, footprint};
use crate::hash::{Map, Set};
use crate::{
    Arch, Binary, Dest, Function, Import, Origin, Recovery, Ref, RefKind, Seed, Segment, Slot,
};

/// 32-bit words, little-endian, concatenated into a code segment.
fn code(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// Thumb halfwords, little-endian, concatenated into a code segment.
fn thumb(halves: &[u16]) -> Vec<u8> {
    halves.iter().flat_map(|h| h.to_le_bytes()).collect()
}

fn image(arch: Arch, base: u64, bytes: Vec<u8>) -> Binary<'static> {
    Binary {
        format: crate::Format::Elf,
        arch: Some(arch),
        entry: Some(base),
        sections: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        segments: vec![Segment {
            addr: base,
            bytes: bytes.into(),
            executable: true,
        }],
        seeds: vec![Seed {
            addr: base,
            origin: Origin::Entry,
        }],
        slots: Vec::new(),
        handlers: Vec::new(),
        extents: Vec::new(),
        got: None,
        rebased: Vec::new(),
        go: 0..0,
    }
}

/// One function at `entry`, `size` bytes, with `refs`: what recovery would
/// find, supplied directly so a test exercises only the value walk.
fn one(entry: u64, size: u64, refs: Vec<Ref>) -> Recovery {
    Recovery {
        functions: vec![Function {
            entry,
            size,
            refs,
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// The calls of a single function of `size` bytes at the image's base (in
/// Thumb, `entry` carries bit 0).
fn walk(arch: Arch, base: u64, entry: u64, bytes: Vec<u8>) -> (Binary<'static>, Vec<Call>) {
    let bin = image(arch, base, bytes);
    let calls = calls(&bin, &one(entry, 0x100, Vec::new()));
    (bin, calls)
}

/// The only syscall in `calls`.
fn syscall(calls: &[Call]) -> &Call {
    let mut syscalls = calls
        .iter()
        .filter(|c| matches!(c.target, Target::Syscall(_)));
    let found = syscalls
        .next()
        .unwrap_or_else(|| panic!("no syscall in {calls:#?}"));
    assert!(
        syscalls.next().is_none(),
        "more than one syscall in {calls:#?}"
    );
    found
}

/// A stack pointer argument's known bytes.
fn stack_bytes(arg: &Value) -> &[Option<u8>] {
    match arg {
        Value::Mem { addr: None, bytes } => bytes,
        _ => panic!("not a stack pointer: {arg:#?}"),
    }
}

/// The pointer argument decodes to `AF_INET`, port 8082, `45.139.197.87`.
fn assert_sockaddr(arg: &Value) {
    let known: Vec<u8> = stack_bytes(arg)
        .iter()
        .map(|b| b.expect("sockaddr byte"))
        .collect();
    assert_eq!(
        &known[..8],
        &[0x02, 0x00, 0x1f, 0x92, 0x2d, 0x8b, 0xc5, 0x57],
        "AF_INET, port 8082, 45.139.197.87",
    );
}

/// Kimwolf's `connect(fd, &sockaddr, 16)`, built field by field on the stack
/// before an `svc`, its number built with `mov` and `add`.
#[test]
fn arm_connect_sockaddr_from_the_stack() {
    let (bin, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1000,
        code(&[
            0xe24dd010, // sub   sp, sp, #16
            0xe3a06000, // mov   r6, #0
            0xe58d6000, // str   r6, [sp]
            0xe58d6004, // str   r6, [sp, #4]
            0xe58d6008, // str   r6, [sp, #8]
            0xe58d600c, // str   r6, [sp, #12]
            0xe3a00002, // mov   r0, #2
            0xe1cd00b0, // strh  r0, [sp]            ; sin_family = AF_INET
            0xe3010f92, // movw  r0, #0x1f92
            0xe6bf0fb0, // rev16 r0, r0              ; port to network order
            0xe1cd00b2, // strh  r0, [sp, #2]        ; sin_port = 8082 (big-endian)
            0xe3a0002d, // mov   r0, #0x2d           ; 45
            0xe5cd0004, // strb  r0, [sp, #4]
            0xe3a0008b, // mov   r0, #0x8b           ; 139
            0xe5cd0005, // strb  r0, [sp, #5]
            0xe3a000c5, // mov   r0, #0xc5           ; 197
            0xe5cd0006, // strb  r0, [sp, #6]
            0xe3a00057, // mov   r0, #0x57           ; 87
            0xe5cd0007, // strb  r0, [sp, #7]
            0xe1a0100d, // mov   r1, sp              ; &sockaddr
            0xe3a02010, // mov   r2, #16
            0xe3a07c01, // mov   r7, #0x100
            0xe287701b, // add   r7, r7, #0x1b       ; 283 = connect
            0xef000000, // svc   #0
            0xe12fff1e, // bx    lr
        ]),
    );
    let connect = syscall(&calls);
    assert_eq!(connect.target, Target::Syscall(Some(283)));
    assert_eq!(bin.syscall(283), Some("connect"));
    assert_sockaddr(&connect.args[1]);
    assert_eq!(connect.args[2], Value::Int(16));
}

/// The same `connect(fd, &sockaddr, 16)` on AArch64: `movz`/`movk` build the
/// fields, `str` writes them to the stack, `x8` holds 203 (connect).
#[test]
fn arm64_connect_sockaddr_from_the_stack() {
    let (bin, calls) = walk(
        Arch::Arm64,
        0x1000,
        0x1000,
        code(&[
            0xd10043ff, // sub   sp, sp, #16
            0x52800040, // mov   w0, #2
            0x790003e0, // strh  w0, [sp]              ; sin_family
            0x529243e1, // mov   w1, #0x921f
            0x790007e1, // strh  w1, [sp, #2]          ; sin_port = 8082 (big-endian)
            0x529165a2, // mov   w2, #0x8b2d
            0x72aaf8a2, // movk  w2, #0x57c5, lsl #16  ; 45.139.197.87
            0xb90007e2, // str   w2, [sp, #4]
            0x910003e1, // mov   x1, sp                ; &sockaddr
            0xd2800202, // mov   x2, #16
            0xd2801968, // mov   x8, #203              ; connect
            0xd4000001, // svc   #0
            0xd65f03c0, // ret
        ]),
    );
    let connect = syscall(&calls);
    assert_eq!(connect.target, Target::Syscall(Some(203)));
    assert_eq!(bin.syscall(203), Some("connect"));
    assert_sockaddr(&connect.args[1]);
    assert_eq!(connect.args[2], Value::Int(16));
}

/// x86-64 `connect` where the sockaddr is built in an `rbp` frame, its address
/// spilled to another stack slot, then reloaded into `rsi` just before the
/// `syscall`, as glibc-linked code does.
#[test]
fn x86_64_connect_sockaddr_spilled_and_reloaded() {
    #[rustfmt::skip]
    let (bin, calls) = walk(Arch::X86_64, 0x1000, 0x1000, vec![
        0x55,                               // push rbp
        0x48, 0x89, 0xe5,                   // mov  rbp, rsp
        0x48, 0x81, 0xec, 0x80, 0, 0, 0,    // sub  rsp, 0x80
        0x66, 0xc7, 0x45, 0xe0, 0x02, 0x00, // mov  word [rbp-0x20], 2      ; AF_INET
        0x66, 0xc7, 0x45, 0xe2, 0x1f, 0x92, // mov  word [rbp-0x1e], 0x921f ; port 8082 BE
        0xc7, 0x45, 0xe4, 0x2d, 0x8b, 0xc5, 0x57, // mov dword [rbp-0x1c], ...; 45.139.197.87
        0x48, 0x8d, 0x45, 0xe0,             // lea  rax, [rbp-0x20]         ; &sockaddr
        0x48, 0x89, 0x45, 0xc0,             // mov  [rbp-0x40], rax         ; spill the pointer
        0x48, 0x8b, 0x75, 0xc0,             // mov  rsi, [rbp-0x40]         ; reload it
        0xba, 0x10, 0x00, 0x00, 0x00,       // mov  edx, 16
        0xb8, 0x2a, 0x00, 0x00, 0x00,       // mov  eax, 42                 ; connect
        0x0f, 0x05,                         // syscall
        0xc3,                               // ret
    ]);
    let connect = syscall(&calls);
    assert_eq!(connect.target, Target::Syscall(Some(42)));
    assert_eq!(bin.syscall(42), Some("connect"));
    assert_sockaddr(&connect.args[1]);
    assert_eq!(connect.args[2], Value::Int(16));
}

/// Linux takes the low 32 bits of the number on x86-64 and arm64: a high
/// half set does not hide the call's name.
#[test]
fn syscall_names_ignore_the_high_half_where_linux_does() {
    #[rustfmt::skip]
    let (bin, calls) = walk(Arch::X86_64, 0x1000, 0x1000, vec![
        0x48, 0xb8, 0x29, 0, 0, 0, 1, 0, 0, 0, // mov rax, 0x1_0000_0029  ; socket
        0x0f, 0x05,                         // syscall
        0xc3,                               // ret
    ]);
    let socket = syscall(&calls);
    assert_eq!(socket.target, Target::Syscall(Some(0x1_0000_0029)));
    assert_eq!(bin.syscall(0x1_0000_0029), Some("socket"));
    let arm64 = image(Arch::Arm64, 0x1000, Vec::new());
    assert_eq!(arm64.syscall(0xffff_ffff_0000_00c6), Some("socket"));
    // Elsewhere, the whole register is the number.
    let mips = image(Arch::Mips, 0x1000, Vec::new());
    assert_eq!(mips.syscall(0x1_0000_0000 + 4183), None);
}

/// 32-bit x86 `int 0x80`: `write(1, buf, 4)` with the buffer in an `ebp`
/// frame below the saved `ebp`, at a negative displacement.
#[test]
fn x86_int_0x80_reads_registers_and_frame() {
    #[rustfmt::skip]
    let (bin, calls) = walk(Arch::X86, 0x1000, 0x1000, vec![
        0x55,                               // push ebp
        0x89, 0xe5,                         // mov  ebp, esp
        0x83, 0xec, 0x10,                   // sub  esp, 16
        0xc7, 0x45, 0xf0, b'A', b'B', b'C', b'D', // mov dword [ebp-0x10], "ABCD"
        0x8d, 0x4d, 0xf0,                   // lea  ecx, [ebp-0x10]
        0xbb, 0x01, 0x00, 0x00, 0x00,       // mov  ebx, 1
        0xba, 0x04, 0x00, 0x00, 0x00,       // mov  edx, 4
        0xb8, 0x04, 0x00, 0x00, 0x00,       // mov  eax, 4                  ; write
        0xcd, 0x80,                         // int  0x80
        0xc3,                               // ret
    ]);
    let write = syscall(&calls);
    assert_eq!(write.target, Target::Syscall(Some(4)));
    assert_eq!(bin.syscall(4), Some("write"));
    assert_eq!(write.args[0], Value::Int(1));
    assert_eq!(stack_bytes(&write.args[1]), b"ABCD".map(Some));
    assert_eq!(write.args[2], Value::Int(4));
}

/// `push` and `pop` move the stack pointer: `[rsp+n]` after a push is the
/// slot `[rsp+n-8]` before it, and a pop reads back what was pushed.
#[test]
fn x86_64_push_and_pop_move_the_stack_pointer() {
    #[rustfmt::skip]
    let (_, calls) = walk(Arch::X86_64, 0x1000, 0x1000, vec![
        0x48, 0x83, 0xec, 0x10,             // sub  rsp, 16
        0xc7, 0x44, 0x24, 0x08, 42, 0, 0, 0, // mov dword [rsp+8], 42
        0x6a, 0x07,                         // push 7
        0x8b, 0x74, 0x24, 0x10,             // mov  esi, [rsp+0x10]         ; the 42
        0x58,                               // pop  rax                     ; the 7
        0x48, 0x89, 0xc7,                   // mov  rdi, rax
        0xb8, 0x3c, 0x00, 0x00, 0x00,       // mov  eax, 60
        0x0f, 0x05,                         // syscall
        0xc3,                               // ret
    ]);
    let exit = syscall(&calls);
    assert_eq!(exit.args[..2], [Value::Int(7), Value::Int(42)]);
}

/// A small constant is an integer even where an image based at zero maps it.
#[test]
fn small_constants_are_integers() {
    #[rustfmt::skip]
    let (_, calls) = walk(Arch::X86_64, 0, 0, vec![
        0xba, 0x10, 0x00, 0x00, 0x00,       // mov  edx, 16
        0xb8, 0x2a, 0x00, 0x00, 0x00,       // mov  eax, 42
        0x0f, 0x05,                         // syscall
        0xc3,                               // ret
    ]);
    assert_eq!(syscall(&calls).args[2], Value::Int(16));
}

/// An unrelated supervisor call must not inherit the EABI number in r7.
#[test]
fn arm_svc_ignores_unrelated_immediates() {
    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1000,
        code(&[
            0xe3a07001, // mov   r7, #1          ; number = exit
            0xef123456, // svc   #0x123456       ; not a Linux syscall
            0xef000000, // svc   #0              ; the real one
            0xe12fff1e, // bx    lr
        ]),
    );
    let exit = syscall(&calls);
    assert_eq!(exit.target, Target::Syscall(Some(1)));
    assert_eq!(exit.addr, 0x1008, "the svc #0 at offset 8");
}

#[test]
fn arm_oabi_uses_the_immediate_for_write() {
    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1000,
        code(&[
            0xe3a07001, // mov r7, #1
            0xe3a00001, // mov r0, #1
            0xef900004, // svc #0x900004 (OABI write)
            0xe12fff1e, // bx lr
        ]),
    );
    let write = syscall(&calls);
    assert_eq!(write.target, Target::Syscall(Some(4)));
    assert_eq!(write.args[0], Value::Int(1));
}

#[test]
fn arm_oabi_socketcall_unpacks_the_stack_vector() {
    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1000,
        code(&[
            0xe3a00002, // mov r0, #2 (AF_INET)
            0xe3a01001, // mov r1, #1 (SOCK_STREAM)
            0xe3a02006, // mov r2, #6 (IPPROTO_TCP)
            0xe92d0007, // push {r0, r1, r2}
            0xe3a00001, // mov r0, #1 (SYS_SOCKET)
            0xe1a0100d, // mov r1, sp
            0xef900066, // svc #0x900066 (OABI socketcall)
            0xe12fff1e, // bx lr
        ]),
    );
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].target,
        Target::Socketcall {
            number: 102,
            operation: Some("socket")
        }
    );
    assert_eq!(
        calls[0].args,
        vec![Value::Int(2), Value::Int(1), Value::Int(6)]
    );
}

#[test]
fn arm_oabi_socketcall_preserves_an_unknown_selector() {
    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1000,
        code(&[
            0xe3a00015, // mov r0, #21 (unassigned selector)
            0xef900066, // svc #0x900066 (OABI socketcall)
            0xe12fff1e, // bx lr
        ]),
    );
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].target,
        Target::Socketcall {
            number: 102,
            operation: None
        }
    );
    assert_eq!(calls[0].args, vec![Value::Int(21)]);
}

/// `ldm sp!, {r4-r7}` loads r7 from a frame slot the walk does not know: the
/// number it held before is gone.
#[test]
fn arm_ldm_overwrites_its_registers() {
    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1000,
        code(&[
            0xe3a07001, // mov   r7, #1
            0xe8bd00f0, // ldm   sp!, {r4-r7}
            0xef000000, // svc   #0
            0xe12fff1e, // bx    lr
        ]),
    );
    assert_eq!(syscall(&calls).target, Target::Syscall(None));
}

/// A store that may not run keeps a frame byte only where it would write
/// what is there already; elsewhere the byte is unknown.
#[test]
fn arm_conditional_store_keeps_what_it_would_not_change() {
    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1000,
        code(&[
            0xe3a01005, // mov   r1, #5
            0xe3a02006, // mov   r2, #6
            0xe58d1000, // str   r1, [sp]
            0xe58d2004, // str   r2, [sp, #4]
            0x158d1000, // strne r1, [sp]       ; the same: kept
            0x158d1004, // strne r1, [sp, #4]   ; 5 over 6: the low byte unknown
            0x158d1008, // strne r1, [sp, #8]   ; over nothing: unknown
            0xe1a0100d, // mov   r1, sp
            0xe3a07004, // mov   r7, #4
            0xef000000, // svc   #0
            0xe12fff1e, // bx    lr
        ]),
    );
    let known = |b: u8| Some(b);
    assert_eq!(
        syscall(&calls).args[1],
        Value::Mem {
            addr: None,
            bytes: vec![
                known(5),
                known(0),
                known(0),
                known(0),
                None,
                known(0),
                known(0),
                known(0)
            ],
        }
    );
}

/// Thumb `connect(fd, &sockaddr, 16)`, the sockaddr stored through `sp` and
/// through a copy of it, its address taken with `add r1, sp, #0`.
#[test]
fn thumb_connect_sockaddr_from_the_stack() {
    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1001,
        thumb(&[
            0xb084, // sub   sp, #16
            0x2002, // movs  r0, #2
            0x9000, // str   r0, [sp]
            0x201f, // movs  r0, #0x1f
            0x466b, // mov   r3, sp
            0x7098, // strb  r0, [r3, #2]
            0xa900, // add   r1, sp, #0
            0x2210, // movs  r2, #16
            0x27ff, // movs  r7, #255
            0x371c, // adds  r7, #28        ; 283 = connect
            0xdf00, // svc   #0
            0x4770, // bx    lr
        ]),
    );
    let connect = syscall(&calls);
    assert_eq!(connect.target, Target::Syscall(Some(283)));
    assert_eq!(
        stack_bytes(&connect.args[1]),
        [Some(2), Some(0), Some(0x1f), Some(0)]
    );
    assert_eq!(connect.args[2], Value::Int(16));
}

/// Thumb's usual syscall number load: `ldr r7, [pc, #n]` from the literal
/// pool after the function.
#[test]
fn thumb_syscall_number_from_a_literal() {
    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1001,
        thumb(&[
            0x4f01, // ldr   r7, [pc, #4]   ; the word at 0x1008
            0x2000, // movs  r0, #0
            0xdf00, // svc   #0
            0x4770, // bx    lr
            0x011b, 0x0000, // .word 283
        ]),
    );
    assert_eq!(syscall(&calls).target, Target::Syscall(Some(283)));
}

/// `push` and `pop` of a register list: a pop restores what the push saved,
/// and a pop of a slot the walk does not know clears its registers.
#[test]
fn thumb_push_and_pop() {
    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1001,
        thumb(&[
            0x2703, // movs  r7, #3
            0xb580, // push  {r7, lr}
            0x2709, // movs  r7, #9
            0xbc80, // pop   {r7}
            0xdf00, // svc   #0
            0x4770, // bx    lr
        ]),
    );
    assert_eq!(syscall(&calls).target, Target::Syscall(Some(3)));

    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1001,
        thumb(&[
            0x2701, // movs  r7, #1
            0xbcf0, // pop   {r4-r7}
            0xdf00, // svc   #0
            0x4770, // bx    lr
        ]),
    );
    assert_eq!(syscall(&calls).target, Target::Syscall(None));
}

/// A Thumb-2 load writes the register in bits 15:12 of its second halfword.
#[test]
fn thumb2_load_writes_rt() {
    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1001,
        thumb(&[
            0x2701, // movs  r7, #1
            0x200b, // movs  r0, #11
            0x9001, // str   r0, [sp, #4]
            0xf8dd, 0x7004, // ldr.w r7, [sp, #4]
            0xdf00, // svc   #0
            0x4770, // bx    lr
        ]),
    );
    assert_eq!(syscall(&calls).target, Target::Syscall(Some(11)));
}

/// An instruction in an `it` block may not run: what it writes is unknown.
#[test]
fn thumb_it_block_is_conditional() {
    let (_, calls) = walk(
        Arch::Arm,
        0x1000,
        0x1001,
        thumb(&[
            0x2701, // movs  r7, #1
            0x2800, // cmp   r0, #0
            0xbf08, // it    eq
            0x2702, // moveq r7, #2
            0xdf00, // svc   #0
            0x4770, // bx    lr
        ]),
    );
    assert_eq!(syscall(&calls).target, Target::Syscall(None));
}

/// `ldr` with an unsigned offset loads, and reads back the frame; `str q0`
/// stores sixteen bytes of a SIMD register, not one of `x0`.
#[test]
fn arm64_loads_and_simd_stores() {
    let (_, calls) = walk(
        Arch::Arm64,
        0x1000,
        0x1000,
        code(&[
            0xd28000a0, // mov   x0, #5
            0xf90007e0, // str   x0, [sp, #8]
            0xd28000e1, // mov   x1, #7
            0xf94007e1, // ldr   x1, [sp, #8]
            0xd2800808, // mov   x8, #64
            0xd4000001, // svc   #0
            0xd65f03c0, // ret
        ]),
    );
    assert_eq!(syscall(&calls).args[1], Value::Int(5));

    let (_, calls) = walk(
        Arch::Arm64,
        0x1000,
        0x1000,
        code(&[
            0x52800040, // mov   w0, #2
            0x790003e0, // strh  w0, [sp]
            0x3d8003e0, // str   q0, [sp]
            0x910003e1, // mov   x1, sp
            0xd2800808, // mov   x8, #64
            0xd4000001, // svc   #0
            0xd65f03c0, // ret
        ]),
    );
    let write = syscall(&calls);
    assert_eq!(write.args[0], Value::Int(2));
    assert_eq!(stack_bytes(&write.args[1]), []);
}

/// ADRP's page offset is signed: one page back.
#[test]
fn arm64_adrp_backward() {
    let (_, calls) = walk(
        Arch::Arm64,
        0x10000,
        0x10000,
        code(&[
            0xf0ffffe1, // adrp  x1, 0xf000
            0xd2800808, // mov   x8, #64
            0xd4000001, // svc   #0
            0xd65f03c0, // ret
        ]),
    );
    assert_eq!(syscall(&calls).args[1], Value::Int(0xf000));
}

/// Register 31 is the zero register as `mov`'s source and a store's data.
#[test]
fn arm64_zero_register() {
    let (_, calls) = walk(
        Arch::Arm64,
        0x1000,
        0x1000,
        code(&[
            0x52824680, // mov   w0, #0x1234
            0xb90007e0, // str   w0, [sp, #4]
            0xb90007ff, // str   wzr, [sp, #4]
            0x2a1f03e1, // mov   w1, wzr
            0x910003e2, // mov   x2, sp
            0xd2800808, // mov   x8, #64
            0xd4000001, // svc   #0
            0xd65f03c0, // ret
        ]),
    );
    let write = syscall(&calls);
    assert_eq!(write.args[1], Value::Int(0));
    assert_eq!(
        stack_bytes(&write.args[2]),
        [None, None, None, None, Some(0), Some(0), Some(0), Some(0)]
    );
}

/// `mov` of a run of ones, rotated and repeated, is a logical immediate.
#[test]
fn arm64_bitmask_immediates() {
    let (_, calls) = walk(
        Arch::Arm64,
        0x1000,
        0x1000,
        code(&[
            0xb27f07e0, // mov   x0, #6
            0xb200f3e1, // mov   x1, #0x5555555555555555
            0x32185fe2, // mov   w2, #0xffffff00
            0xb2420fe3, // mov   x3, #0xc000000000000003
            0x32009fe4, // mov   w4, #0x00ff00ff
            0xb24003e5, // mov   x5, #1
            0xd2800808, // mov   x8, #64
            0xd4000001, // svc   #0
            0xd65f03c0, // ret
        ]),
    );
    let values = [
        6,
        0x5555_5555_5555_5555,
        0xffff_ff00,
        0xc000_0000_0000_0003,
        0x00ff_00ff,
        1,
    ];
    assert_eq!(syscall(&calls).args, values.map(Value::Int));
}

/// The same code, called as Unix, Windows and Go call it. A second call sees
/// nothing the first may have changed.
#[test]
fn x86_64_calling_conventions() {
    #[rustfmt::skip]
    let mut bin = image(Arch::X86_64, 0x1000, vec![
        0xb8, 0x07, 0x00, 0x00, 0x00,       // mov  eax, 7
        0xbb, 0x06, 0x00, 0x00, 0x00,       // mov  ebx, 6
        0xb9, 0x05, 0x00, 0x00, 0x00,       // mov  ecx, 5
        0xbf, 0x04, 0x00, 0x00, 0x00,       // mov  edi, 4
        0xba, 0x03, 0x00, 0x00, 0x00,       // mov  edx, 3
        0x41, 0xb8, 0x09, 0x00, 0x00, 0x00, // mov  r8d, 9
        0xe8, 0x00, 0x00, 0x00, 0x00,       // call +0
        0xe8, 0x00, 0x00, 0x00, 0x00,       // call +0
        0xc3,                               // ret
    ]);
    let known = |bin: &Binary<'_>| -> Vec<Vec<Option<u64>>> {
        let value = |value: &Value| match value {
            Value::Int(n) => Some(*n),
            _ => None,
        };
        calls(bin, &one(0x1000, 0x100, Vec::new()))
            .iter()
            .map(|call| call.args.iter().map(value).collect())
            .collect()
    };
    let unix = vec![Some(4), None, Some(3), Some(5), Some(9)];
    assert_eq!(known(&bin), [unix.clone(), vec![]]);
    bin.format = crate::Format::Pe;
    assert_eq!(known(&bin), [vec![Some(5), Some(3), Some(9)], vec![]]);
    // Go's is the same on every system, for its own functions only.
    bin.go = 0x1000..0x1100;
    let go = vec![Some(7), Some(6), Some(5), Some(4), None, Some(9)];
    assert_eq!(known(&bin), [go, vec![]]);
    bin.format = crate::Format::Elf;
    bin.go = 0x2000..0x3000;
    assert_eq!(known(&bin), [unix, vec![]]);
}

/// A call through an import's slot, through another slot of the same
/// import, and through a stub that only jumps through the slot, each reaches
/// the import; a call through any other slot has no known target.
#[test]
fn calls_reach_imports_through_slots_and_stubs() {
    #[rustfmt::skip]
    let mut bin = image(Arch::X86_64, 0x1000, vec![
        0xff, 0x15, 0xfa, 0x1f, 0x00, 0x00, // call [rip+0x1ffa]            ; 0x3000
        0xff, 0x15, 0xfc, 0x1f, 0x00, 0x00, // call [rip+0x1ffc]            ; 0x3008
        0xe8, 0x0f, 0x00, 0x00, 0x00,       // call 0x1020                  ; the stub
        0xff, 0x15, 0xe9, 0x2f, 0x00, 0x00, // call [rip+0x2fe9]            ; 0x4000
        0xc3,                               // ret
    ]);
    bin.imports = vec![Import {
        name: "connect".into(),
        slot: Some(0x3000),
        ..Default::default()
    }];
    bin.slots = [0x3000, 0x3008]
        .map(|slot| Slot {
            slot,
            name: "connect".into(),
            import: None,
        })
        .to_vec();
    bin.index_slots();
    let mut funcs = one(0x1000, 0x18, Vec::new());
    funcs.stubs.insert(0x1020, 0x3000);
    let targets: Vec<Target> = calls(&bin, &funcs).iter().map(|c| c.target).collect();
    assert_eq!(
        targets,
        [
            Target::Import(0),
            Target::Import(0),
            Target::Import(0),
            Target::Unknown
        ]
    );
}

/// A slot two different imports claim names neither: which the loader
/// leaves there depends on the loader, so a decoy (an `exit` that would end
/// the caller's block, a harmless name for `connect`) cannot pass for it.
/// The same import claiming a slot twice is no contest.
#[test]
fn contested_slots_name_no_import() {
    #[rustfmt::skip]
    let mut bin = image(Arch::X86_64, 0x1000, vec![
        0xff, 0x15, 0xfa, 0x1f, 0x00, 0x00, // call [rip+0x1ffa]            ; 0x3000
        0xff, 0x15, 0xfc, 0x1f, 0x00, 0x00, // call [rip+0x1ffc]            ; 0x3008
        0xc3,                               // ret
    ]);
    let import = |name: &str, library: &str, slot: u64| Import {
        name: name.into(),
        library: Some(library.into()),
        slot: Some(slot),
        ..Default::default()
    };
    bin.imports = vec![
        import("connect", "libc.so.6", 0x3000),
        import("exit", "decoy.so", 0x3000),
        import("puts", "libc.so.6", 0x3008),
    ];
    let slot = |slot: u64, name: &str| Slot {
        slot,
        name: name.into(),
        import: None,
    };
    bin.slots = vec![
        slot(0x3000, "connect"),
        slot(0x3000, "exit"),
        // GLOB_DAT and JUMP_SLOT of one symbol.
        slot(0x3008, "puts"),
        slot(0x3008, "puts"),
    ];
    bin.index_slots();
    assert!(bin.import(0x3000).is_none());
    assert!(
        bin.slots
            .iter()
            .all(|s| s.slot != 0x3000 || s.name.is_empty())
    );
    assert_eq!(bin.import(0x3008).map(|(i, _)| i), Some(2));
    let targets: Vec<Target> = calls(&bin, &one(0x1000, 0xd, Vec::new()))
        .iter()
        .map(|c| c.target)
        .collect();
    assert_eq!(targets, [Target::Unknown, Target::Import(2)]);

    // By name alone, as an ELF file's relocations name them.
    bin.imports.iter_mut().for_each(|i| i.slot = None);
    bin.slots = vec![slot(0x3000, "exit"), slot(0x3000, "connect")];
    bin.index_slots();
    assert!(bin.import(0x3000).is_none());
}

/// The walk resets where control may arrive from elsewhere (a branch
/// target), and does not decode what no block reaches (the bytes after a
/// return).
#[test]
fn walk_resets_at_joins_and_skips_unreached_bytes() {
    #[rustfmt::skip]
    let bin = image(Arch::X86_64, 0x1000, vec![
        0xb8, 0x2a, 0x00, 0x00, 0x00,       // mov  eax, 42
        0x0f, 0x05,                         // syscall
        0xb8, 0x2a, 0x00, 0x00, 0x00,       // mov  eax, 42
        0x0f, 0x05,                         // syscall                      ; a branch target
        0xc3,                               // ret
        0xb8, 0x3c, 0x00, 0x00, 0x00,       // mov  eax, 60                 ; unreached
        0x0f, 0x05,                         // syscall
        0xc3,                               // ret
    ]);
    let branch = Ref {
        from: 0x1010,
        to: Dest::Code(0x100c),
        kind: RefKind::Branch,
    };
    let found: Vec<(u64, Target)> = calls(&bin, &one(0x1000, 0x17, vec![branch]))
        .iter()
        .map(|c| (c.addr, c.target))
        .collect();
    assert_eq!(
        found,
        [
            (0x1005, Target::Syscall(Some(42))),
            (0x100c, Target::Syscall(None))
        ]
    );
}

/// Overlapping functions walk the same call; the record kept is the one whose
/// walk saw more of its arguments.
#[test]
fn overlapping_walks_keep_the_richest_record() {
    #[rustfmt::skip]
    let bin = image(Arch::X86_64, 0x1000, vec![
        0xbf, 0x05, 0x00, 0x00, 0x00,       // mov  edi, 5
        0xe8, 0xf6, 0x0f, 0x00, 0x00,       // call 0x2000                  ; also an entry
        0xc3,                               // ret
    ]);
    let funcs = Recovery {
        functions: vec![
            Function {
                entry: 0x1000,
                size: 11,
                ..Default::default()
            },
            Function {
                entry: 0x1005,
                size: 6,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let found = calls(&bin, &funcs);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].target, Target::Addr(0x2000));
    assert_eq!(found[0].args, [Value::Int(5)]);
}

/// Where recovery says what it decoded, a walk leaves code another function
/// decoded to that function, whose walk starts afresh at its entry: the
/// value the first function's path left is not one every path gives.
#[test]
fn walks_leave_other_functions_code_to_them() {
    #[rustfmt::skip]
    let bin = image(Arch::X86_64, 0x1000, vec![
        0xbf, 0x05, 0x00, 0x00, 0x00,       // mov  edi, 5
        0xe8, 0xf6, 0x0f, 0x00, 0x00,       // call 0x2000                  ; another entry
        0xc3,                               // ret
    ]);
    let mut funcs = Recovery {
        functions: vec![
            Function {
                entry: 0x1000,
                size: 11,
                ..Default::default()
            },
            Function {
                entry: 0x1005,
                size: 6,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    funcs.runs.insert(0x1000, vec![(0x1000, 0x1005)]);
    funcs.runs.insert(0x1005, vec![(0x1005, 0x100b)]);
    let found = calls(&bin, &funcs);
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].target, Target::Addr(0x2000));
    assert_eq!(found[0].args, []);
}

/// Code no function decoded that a walk runs straight into (a call after
/// one recovery took not to return, as Go's `deferreturn` follows a panic)
/// is walked on from the code before it.
#[test]
fn walks_run_on_into_code_no_function_decoded() {
    #[rustfmt::skip]
    let bin = image(Arch::X86_64, 0x1000, vec![
        0xe8, 0xfb, 0x0f, 0x00, 0x00,       // call 0x2000                  ; never returns
        0xbf, 0x09, 0x00, 0x00, 0x00,       // mov  edi, 9                  ; not decoded
        0xe8, 0xf1, 0x1f, 0x00, 0x00,       // call 0x3000
        0xc3,                               // ret
    ]);
    let mut funcs = one(0x1000, 0x10, Vec::new());
    funcs.runs.insert(0x1000, vec![(0x1000, 0x1005)]);
    let found: Vec<(u64, Target, Vec<Value>)> = calls(&bin, &funcs)
        .into_iter()
        .map(|c| (c.addr, c.target, c.args))
        .collect();
    assert_eq!(
        found,
        [
            (0x1000, Target::Addr(0x2000), Vec::new()),
            (0x100a, Target::Addr(0x3000), vec![Value::Int(9)]),
        ]
    );
}

/// The calls of a fixture, recovered as a consumer would.
fn fixture(name: &str, check: impl Fn(&Binary<'_>, &[Call])) {
    let Some(path) = crate::tests::fixture_path(&format!("{name}.zst")) else {
        return;
    };
    let compressed = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let bytes =
        zstd::decode_all(&compressed[..]).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let bin = crate::parse(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
    let funcs = crate::recover(&bin, &crate::Limits::DEFAULT);
    check(&bin, &calls(&bin, &funcs));
}

/// A static glibc executable's startup asks for its CET status:
/// `arch_prctl(ARCH_CET_STATUS, buf)`, the number and the first argument
/// constants.
#[test]
fn fixture_static_glibc_syscall() {
    fixture("apply-seccomp", |bin, calls| {
        let call = calls
            .iter()
            .find(|c| c.addr == 0x4035fe)
            .expect("the syscall");
        assert_eq!(call.target, Target::Syscall(Some(158)));
        assert_eq!(bin.syscall(158), Some("arch_prctl"));
        assert_eq!(call.args.first(), Some(&Value::Int(0x3001)));
    });
}

/// A shared library's calls through its PLT stubs reach their imports, with
/// their constant arguments: `__cxa_allocate_exception(8)`.
#[test]
fn fixture_plt_calls_reach_imports() {
    fixture("classic-level-linux-x64.node", |bin, calls| {
        let call = calls.iter().find(|c| c.addr == 0x1702c).expect("the call");
        let Target::Import(index) = call.target else {
            panic!("not an import: {call:#?}");
        };
        assert_eq!(bin.imports[index].name, "__cxa_allocate_exception");
        assert_eq!(call.args, [Value::Int(8)]);
    });
}

/// Static-PIE musl binaries call internal syscall wrappers (compiled without
/// `.eh_frame` or frame pointers) through `R_*_RELATIVE` GOT slots. Recovery
/// follows the rebased slot to the wrapper and finds its direct syscall.
#[test]
fn rebased_got_call_recovers_frameless_syscall_stub() {
    let mut bin = image(
        Arch::X86_64,
        0x1000,
        vec![
            // 0x1000: call qword ptr [rip + 0x1ffa] -> slot 0x3000; ret
            0xff, 0x15, 0xfa, 0x1f, 0x00, 0x00, 0xc3, 0x90,
            // 0x1008: sub rsp, 8; mov eax, 319 (memfd_create); syscall; add rsp, 8; ret
            0x48, 0x83, 0xec, 0x08, 0xb8, 0x3f, 0x01, 0x00, 0x00, 0x0f, 0x05, 0x48, 0x83, 0xc4,
            0x08, 0xc3,
        ],
    );
    bin.segments.push(Segment {
        addr: 0x3000,
        bytes: vec![0u8; 8].into(),
        executable: false,
    });
    bin.rebased.push((0x3000, 0x1008));

    let funcs = crate::recover(&bin, &crate::Limits::DEFAULT);
    assert!(
        funcs.function(0x1008).is_some(),
        "rebased GOT target 0x1008 should be recovered as a function"
    );
    let recovered = calls(&bin, &funcs);
    assert!(
        recovered
            .iter()
            .any(|c| c.addr == 0x1000 && c.target == Target::Addr(0x1008)),
        "caller slot call should resolve to 0x1008: {recovered:#?}"
    );
    assert!(
        recovered
            .iter()
            .any(|c| c.target == Target::Syscall(Some(319))),
        "memfd_create syscall inside stub should be recovered: {recovered:#?}"
    );
}

/// RISC-V64 syscall recovery tracks `addi`/`ecall` (including compressed `c.li`)
/// for syscall number `a7` and arguments `a0..a5`.
#[test]
fn riscv64_syscall_recovers_number_and_args() {
    let mut code = Vec::new();
    let emit = |buf: &mut Vec<u8>, w: u32| buf.extend_from_slice(&w.to_le_bytes());
    let addi = |rd: u32, rs1: u32, imm: i32| -> u32 {
        (((imm as u32) & 0xfff) << 20) | (rs1 << 15) | (rd << 7) | 0x13
    };
    // bpf(BPF_PROG_LOAD=5, ...): a0=5, a7=280, ecall
    emit(&mut code, addi(10, 0, 5));
    emit(&mut code, addi(17, 0, 280));
    emit(&mut code, 0x0000_0073); // ecall
    // mmap(..., PROT_RWX=7, MAP_PRIVATE|MAP_ANON=0x22, ...): a2=7, a3=0x22, a7=222, ecall
    emit(&mut code, addi(12, 0, 7));
    emit(&mut code, addi(13, 0, 0x22));
    emit(&mut code, addi(17, 0, 222));
    emit(&mut code, 0x0000_0073); // ecall
    // ret (jalr x0, ra, 0)
    emit(&mut code, 0x0000_8067);

    let bin = image(Arch::RiscV64, 0x1000, code.clone());
    let funcs = one(0x1000, code.len() as u64, Vec::new());
    let recovered = calls(&bin, &funcs);

    let bpf = recovered
        .iter()
        .find(|c| c.target == Target::Syscall(Some(280)))
        .expect("bpf syscall recovered");
    assert_eq!(bin.syscall(280), Some("bpf"));
    assert_eq!(bpf.args.first(), Some(&Value::Int(5)));

    let mmap = recovered
        .iter()
        .find(|c| c.target == Target::Syscall(Some(222)))
        .expect("mmap syscall recovered");
    assert_eq!(bin.syscall(222), Some("mmap"));
    assert_eq!(mmap.args.get(2), Some(&Value::Int(7)));
    assert_eq!(mmap.args.get(3), Some(&Value::Int(0x22)));
}

/// MIPS O32 (little-endian) syscall recovery tracks `addiu`/`ori`/`syscall` for
/// `$v0` syscall number and `$a0..$a3` arguments.
#[test]
fn mips_o32_syscall_recovers_number_and_args() {
    let mut code = Vec::new();
    let emit = |buf: &mut Vec<u8>, w: u32| buf.extend_from_slice(&w.to_le_bytes());
    let addiu = |rt: u32, rs: u32, imm: i16| -> u32 {
        (0x09 << 26) | (rs << 21) | (rt << 16) | u32::from(imm as u16)
    };
    // socket(AF_INET=2, SOCK_RAW=3, IPPROTO_ICMP=1): $a0=2, $a1=3, $a2=1, $v0=4183, syscall
    emit(&mut code, addiu(4, 0, 2));
    emit(&mut code, addiu(5, 0, 3));
    emit(&mut code, addiu(6, 0, 1));
    emit(&mut code, addiu(2, 0, 4183));
    emit(&mut code, 0x0000_000c); // syscall
    emit(&mut code, 0x03e0_0008); // jr $ra
    emit(&mut code, 0x0000_0000); // nop

    let bin = image(Arch::MipsEl, 0x1000, code.clone());
    let funcs = one(0x1000, code.len() as u64, Vec::new());
    let recovered = calls(&bin, &funcs);

    let sock = recovered
        .iter()
        .find(|c| c.target == Target::Syscall(Some(4183)))
        .expect("socket syscall recovered");
    assert_eq!(bin.syscall(4183), Some("socket"));
    assert_eq!(sock.args, [Value::Int(2), Value::Int(3), Value::Int(1)]);
}

/// Syscalls two bytes apart that all pass the same pointers are each
/// recorded, their arguments only while the memory for them lasts.
#[test]
fn repeated_arguments_are_bounded() {
    const SYSCALLS: usize = 200_000;
    let mut bytes = Vec::new();
    for lea in [[0x48, 0x8d, 0x3d], [0x48, 0x8d, 0x35], [0x48, 0x8d, 0x15]] {
        bytes.extend(lea); // lea rdi / rsi / rdx, [rip + 0x100]
        bytes.extend(0x100_u32.to_le_bytes());
    }
    bytes.extend([0x0f, 0x05].repeat(SYSCALLS));
    bytes.push(0xc3);
    let size = bytes.len() as u64;
    let bin = image(Arch::X86_64, 0x40_0000, bytes);
    let calls = calls(&bin, &one(0x40_0000, size, Vec::new()));
    assert_eq!(calls.len(), SYSCALLS);
    assert_eq!(calls[0].args.len(), 3);
    assert!(calls[SYSCALLS - 1].args.is_empty());
    let memory: usize = calls.iter().map(super::footprint).sum();
    assert!(memory <= super::LEAST_ARGS, "{memory} bytes");
}

/// What [`calls_in_pieces`] gives however a caller runs the pieces: all of
/// them forward, backward or on threads of its own, every other one, none.
fn in_pieces(bin: &Binary<'_>, funcs: &Recovery) -> [Vec<Call>; 5] {
    [
        calls_in_pieces(bin, funcs, |pieces, walk| (0..pieces).for_each(walk)),
        calls_in_pieces(bin, funcs, |pieces, walk| (0..pieces).rev().for_each(walk)),
        calls_in_pieces(bin, funcs, |pieces, walk| {
            std::thread::scope(|scope| {
                for thread in 0..4 {
                    scope.spawn(move || (thread..pieces).step_by(4).for_each(walk));
                }
            });
        }),
        calls_in_pieces(bin, funcs, |pieces, walk| {
            (1..pieces).step_by(2).for_each(walk);
        }),
        calls_in_pieces(bin, funcs, |_, _| {}),
    ]
}

/// More functions than a piece holds, a syscall in each: every piece's
/// calls come back, whichever pieces the caller ran.
#[test]
fn pieces_give_every_functions_calls() {
    const FUNCTIONS: u32 = 1000;
    let bytes = (0..FUNCTIONS)
        .flat_map(|number| {
            let mut function = vec![0xb8]; // mov  eax, number
            function.extend(number.to_le_bytes());
            function.extend([0x0f, 0x05, 0xc3]); // syscall; ret
            function
        })
        .collect();
    let bin = image(Arch::X86_64, 0x1000, bytes);
    let funcs = Recovery {
        functions: (0..u64::from(FUNCTIONS))
            .map(|i| Function {
                entry: 0x1000 + 8 * i,
                size: 8,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    let whole = calls(&bin, &funcs);
    assert_eq!(whole.len(), 1000);
    assert_eq!(whole[999].target, Target::Syscall(Some(999)));
    for found in in_pieces(&bin, &funcs) {
        assert_eq!(found, whole);
    }
}

/// Two functions run on into the same code no function decoded. The one
/// walked first takes it, with what its own code left in the registers,
/// though the other's walk would resolve more: so too when each was first
/// walked without the other.
#[test]
fn pieces_leave_undecoded_code_to_the_first_function() {
    #[rustfmt::skip]
    let bin = image(Arch::X86_64, 0x1000, vec![
        0xbf, 0x07, 0x00, 0x00, 0x00,       // mov  edi, 7                  ; the outer function's
        0xbe, 0x01, 0x00, 0x00, 0x00,       // mov  esi, 1                  ; both functions'
        0xe8, 0xf1, 0x1f, 0x00, 0x00,       // call 0x3000                  ; not decoded
        0xc3,                               // ret
    ]);
    let outer = Function {
        entry: 0x1000,
        size: 0x10,
        ..Default::default()
    };
    let inner = Function {
        entry: 0x1005,
        size: 0xb,
        ..Default::default()
    };
    let recovery = |functions: Vec<Function>| {
        let mut funcs = Recovery {
            functions,
            ..Default::default()
        };
        funcs.runs.insert(0x1000, vec![(0x1000, 0x100a)]);
        funcs.runs.insert(0x1005, vec![(0x1005, 0x100a)]);
        funcs
    };
    let unknown_first = [Value::Unknown, Value::Int(1)];
    for (functions, args) in [
        (
            vec![outer.clone(), inner.clone()],
            &[Value::Int(7), Value::Int(1)],
        ),
        (vec![inner, outer], &unknown_first),
    ] {
        let funcs = recovery(functions);
        let whole = calls(&bin, &funcs);
        assert_eq!(whole.len(), 1, "{whole:#?}");
        assert_eq!(whole[0].addr, 0x100a);
        assert_eq!(whole[0].args, args);
        for found in in_pieces(&bin, &funcs) {
            assert_eq!(found, whole);
        }
    }
}

/// Pieces hold no more arguments between them than the calls may keep: past
/// that the functions are walked in turn, to the same calls.
#[test]
fn pieces_are_bounded_as_the_calls_are() {
    const SYSCALLS: usize = 200_000;
    let mut bytes = Vec::new();
    for lea in [[0x48, 0x8d, 0x3d], [0x48, 0x8d, 0x35], [0x48, 0x8d, 0x15]] {
        bytes.extend(lea); // lea rdi / rsi / rdx, [rip + 0x100]
        bytes.extend(0x100_u32.to_le_bytes());
    }
    bytes.extend([0x0f, 0x05].repeat(SYSCALLS));
    bytes.push(0xc3);
    let size = bytes.len() as u64;
    let bin = image(Arch::X86_64, 0x40_0000, bytes);
    let funcs = one(0x40_0000, size, Vec::new());
    let whole = calls(&bin, &funcs);
    assert!(whole[SYSCALLS - 1].args.is_empty());
    for found in in_pieces(&bin, &funcs) {
        assert_eq!(found, whole);
    }
}

/// The calls kept of those listed as they came are the calls kept when each
/// is decided on as it comes: with memory for all their arguments, for
/// some, and for none, and when it runs out part of the way.
#[test]
fn calls_listed_are_kept_as_those_decided_one_by_one() {
    let mut x = 0x1234_5678_u32;
    let mut next = |most: u32| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x % most
    };
    let mut found = Vec::new();
    for _ in 0..600 {
        let mut args = Vec::new();
        for _ in 0..next(4) {
            args.push(match next(4) {
                0 => Value::Unknown,
                1 => Value::Int(u64::from(next(9))),
                _ => Value::Mem {
                    addr: None,
                    bytes: (0..next(5)).map(|_| (next(3) != 0).then_some(7)).collect(),
                },
            });
        }
        // Room for no more than it holds, as a copy has: they take alike.
        args.shrink_to_fit();
        found.push(Call {
            // Few addresses: most are found many times.
            addr: 0x1000 + u64::from(next(150)),
            target: Target::Addr(u64::from(next(1000))),
            args,
        });
    }
    let all: usize = found.iter().map(footprint).sum();
    assert!(all > 0);
    for args in [0, 1, all / 7, all / 2, all - 1, all, all + 1, usize::MAX] {
        let mut one_by_one = Tight {
            kept: Map::default(),
            left: args,
        };
        found
            .iter()
            .cloned()
            .for_each(|call| one_by_one.record(call));
        let mut expected: Vec<Call> = one_by_one.kept.into_values().collect();
        expected.sort_unstable_by_key(|call| call.addr);

        let mut shared = Shared {
            decoded: &[],
            walked: Set::default(),
            found: Vec::new(),
            cost: 0,
            args,
            tight: None,
        };
        found.iter().cloned().for_each(|call| shared.record(call));
        assert_eq!(shared.tight.is_some(), all > args, "{args}");
        assert_eq!(shared.kept(), expected, "{args}");
    }
}

/// Whether `value` is a pointer to bytes that start with `text`.
fn points_to(value: &Value, text: &str) -> bool {
    matches!(value, Value::Mem { addr: Some(_), bytes }
        if bytes.iter().copied().take(text.len()).eq(text.bytes().map(Some)))
}

/// Windows passes `RegOpenKeyExA(key, "...\\Run", 0, access)` in `rcx`,
/// `rdx`, `r8` and `r9`.
#[test]
fn fixture_win64_arguments() {
    fixture("clipper-win64", |bin, calls| {
        let to = |name: &str| {
            let call = calls.iter().find(
                |call| matches!(call.target, Target::Import(i) if bin.imports()[i].name == name),
            );
            &call.unwrap_or_else(|| panic!("no call of {name}")).args
        };
        let open = to("RegOpenKeyExA");
        assert!(points_to(&open[1], "Software\\Microsoft\\Windows\\Cu"));
        assert_eq!(open[2..], [Value::Int(0), Value::Int(2)]);
        let set = to("RegSetValueExA");
        assert!(points_to(&set[1], "WindowsUpdateSvc\0"));
        assert_eq!(set[2..], [Value::Int(0), Value::Int(1)]);
    });
}

/// Go passes a string's address and length in `rax` and `rbx`, also in a
/// binary whose function table garble marked as no Go version's.
#[test]
fn fixture_garbled_go_arguments() {
    fixture("go-garble-watchdog", |bin, calls| {
        assert!(!bin.go_code().is_empty());
        let text = "failed to get system page size";
        assert!(calls.iter().any(|call| {
            matches!(&call.args[..], [at, Value::Int(len), ..]
                if *len == text.len() as u64 && points_to(at, text))
        }));
    });
}
