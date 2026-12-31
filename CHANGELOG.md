# Changelog

Notable changes to binform. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Features

- Calls in Go 1.18 and later binaries now read Go's own argument registers, on x86-64 and AArch64; `Binary::go_code` gives the code that uses them.
- `Binary::bytes_at` reads the file's bytes at a mapped address.

### Fixes

- Calls in x86-64 PE files now read the Windows argument registers (`rcx`, `rdx`, `r8`, `r9`) instead of the Unix ones.
- AArch64 constants moved with a logical immediate (`mov x0, #6`) are now tracked.

## [1.0.1] - 2026-12-22

### Security

- Mach-O export trie edges that never end now count against the name budget, instead of costing quadratic time.
- Library names repeated across Mach-O imports and re-exports, and import names repeated across thunks, are now bounded.
- Overlapping functions and jumps that share a table no longer multiply references without bound; recovery stops and sets `truncated`.
- A jump table is no longer read past the entry that ends it, work that came out of no budget.
- Long runs of branches no longer copy every register's value for each, and repeated call arguments are now bounded.

### Fixes

- Mach-O exports at address zero, such as an object file's first function, now keep their address.

## [1.0.0] - 2026-12-16

### Features

- The `calls` walk now tracks MIPS32 and MIPS64 syscalls and arguments, delay slots and both byte orders included.
- RISC-V RV32 and RV64 syscalls and call arguments are now tracked, compressed `C` instructions included.
- Older Linux Arm OABI syscalls hidden in `svc` immediates are now recovered instead of ignored.
- Multiplexed Arm OABI socketcalls now report `Target::Socketcall` with the operation named and its argument vector unpacked.

### Fixes

- Calls and jumps through rebased GOT slots now follow internal code, recovering frameless static-PIE syscall stubs.

## [0.9.2] - 2026-11-22

### Features

- Universal Mach-O files are now read as the slice the host runs, falling back to x86-64, then arm64.

## [0.9.1] - 2026-11-05

### Security

- A file could make two imports claim one slot, passing `connect` off as something harmless; such slots now name nothing.
- A syscall number with junk in its high 32 bits no longer hides its name on x86-64 and arm64 Linux.
- Overlapping segments, endless LEB128 runs and export tries with shared nodes no longer cost quadratic time.
- Names repeated across relocations, version records and re-exports now count against the name budget, so copies stay bounded.
- Repeated Mach-O symbol table commands and shared `.eh_frame` CIEs are now parsed once, not once per mention.
- Each jump table case now costs one instruction of budget, so a shared table cannot multiply recovery work.
- Relocating an object copies at most twice the file's size in section bytes, whatever its headers claim.
- The `binform-ab` tool no longer writes through a planted temporary-file link, and it refuses zstd bombs.

### Fixes

- The `calls` walk no longer carries register values from another function's code; it starts afresh at that function's entry.
- Data inside a function's address span is no longer decoded as instructions, so it yields no phantom call sites.

### Optimizations

- x86 decoding reuses one `iced-x86` decoder across instructions instead of building a new one for each.
- Function recovery keeps a compact record per instruction, a twelfth the size, and walks blocks without repeated searches.
- Conditional Arm instructions now cost as much as unconditional ones, however full the stack frame.
- The `calls` walk visits join points in order and keeps one record per site, without a final sort.

## [0.9.0] - 2026-11-04

The first public release.

- `parse(&[u8]) -> Result<Binary, Error>` reads ELF, PE and Mach-O headers,
  thin or universal, into a `Binary`: format, instruction set, entry point,
  sections, imports and exports, read through accessors.
- `recover(&Binary, &Limits) -> Recovery` recovers functions, basic blocks,
  complexity and references. A reference's `Dest` is code, or a memory slot
  and the import the loader writes there.
- `calls(&Binary, &Recovery) -> Vec<Call>` reads the arguments of each call
  and syscall site on x86, x86-64, Arm and A64, and resolves calls through
  import slots and stubs to `Target::Import`.
- Public enums and output structs are `#[non_exhaustive]`. `Arch` and
  `Format` display as toolchains name them (`x86-64`, `ppc64le`, `Mach-O`).
- Per-function diagnostics are behind the `diagnostics` feature, outside
  the stable API.
- Every count a header claims is cut to the bytes that hold it and to a
  budget, so a file costs work in proportion to its size. The library has
  no `unsafe` and no overflowing arithmetic, and CI fuzzes `parse` and
  `recover`.
