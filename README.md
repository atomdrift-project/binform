# binform

![binform logo](docs/logo-small.png)

binform finds the functions in a binary. Given the bytes of an ELF, PE or
Mach-O file, it reports where each function starts and ends, its basic
blocks and complexity, the calls and jumps it makes, and the arguments its
calls and syscalls pass. The input is assumed hostile.

```rust
let bytes = std::fs::read("a.out")?;
let bin = binform::parse(&bytes)?;
let recovery = binform::recover(&bin, &binform::Limits::DEFAULT);
for f in &recovery.functions {
    println!("{:#x} {} blocks", f.entry, f.blocks);
}
```

It decodes x86, Arm, AArch64, MIPS, PowerPC, RISC-V, LoongArch, s390x,
SPARC, SuperH, m68k, OpenRISC, MicroBlaze, ARC, C-SKY, M\*Core, Nios II,
Xtensa and eBPF.

## Why not use goblin or rizin?

We began with goblin; but it's parser wasn't lenient enough to handle the  malformed binaries common in malware.

We moved to rizin, which was perfect other than being too slow. binform is 65X faster in our test corpus. In general, we strive to emulate rizin's findings.

## Status

Stable. What it does not yet supported is in [docs/limitations.md](docs/limitations.md). 

Bug reports with samples help most; see [CONTRIBUTING.md](CONTRIBUTING.md). Apache-2.0.
