//! Call and syscall sites, with the values their arguments carry.
//!
//! [`calls`] walks each recovered function, tracking what its instructions
//! put in registers and stack slots, so that at every call and syscall it can
//! say what the arguments are: a constant, or a pointer and the bytes behind
//! it. Nothing here knows what the arguments mean; a caller decodes, say, the
//! `sockaddr` a `connect` points at.
//!
//! The walk is the value-tracking counterpart of function recovery. It
//! decodes a function's blocks in address order: from each place control may
//! arrive from elsewhere (the entry, a branch or jump target, a landing pad)
//! up to a jump, return or trap, where it skips to the next such place. At
//! each of those places the value model is reset, so a value is used only
//! where it holds on every path the recovered edges show. A function's walk
//! decodes the code recovery decoded in it, and code no function decoded
//! that it runs straight into (a call after one that does not return), once
//! for all functions; it skips the rest of its span (other functions' code,
//! or data). Work is linear in what recovery decoded and the code, however
//! many functions overlap, and records are kept one per call site.
//!
//! [`calls_in_pieces`] gives the same calls sooner to a caller with threads
//! to spare: the only thing one function's walk needs of another's is which
//! of that undecoded code it has walked, so each is walked as if none had
//! been, and walked again in its turn where that proved wrong.

mod arm;
mod arm64;
mod mips;
mod riscv;
mod state;
#[cfg(test)]
mod tests;
mod x86;

use crate::hash::{Map, Set};
use crate::isa::{Flow, Insn, Memory};
use crate::{Arch, Binary, Dest, Format, Function, Recovery, RefKind};
use state::{State, Val};
use std::collections::hash_map::Entry;
use std::iter::once;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

/// The most bytes read from behind a pointer argument: enough for the
/// sockaddr structures a caller decodes, and bounded so a pointer into a huge
/// mapped segment copies no more.
pub(crate) const MAX_POINTED: usize = 64;

/// Bytes of memory all calls' arguments may take, for each byte of code:
/// several times what real code comes to. Syscalls two bytes apart may each
/// pass the same six pointers, a kilobyte of arguments at every one.
const ARGS_PER_CODE_BYTE: usize = 32;

/// The least of that memory, for the smallest binaries.
const LEAST_ARGS: usize = 64 << 20;

/// Functions in a piece of [`calls_in_pieces`]: about a millisecond's walk.
const PIECE: usize = 256;

/// Bytes a piece takes at a time of the memory all pieces may hold: about
/// what its calls come to, so that it takes them once or twice. Taken call
/// by call, the count went from core to core at every call and the walks
/// ran seven times slower on twelve threads than on one.
const GRANT: usize = 64 << 10;

/// The most calls a piece makes room for before it has found any: sixteen
/// a function, three times what the functions of a large binary come to.
const PIECE_CALLS: usize = 16 * PIECE;

/// A call or syscall, and the values of its arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Call {
    /// Address of the call or syscall instruction.
    pub addr: u64,
    /// Where it goes.
    pub target: Target,
    /// Its arguments, in the calling convention's order: the integer and
    /// pointer registers that carry the first arguments, as many as the
    /// convention and the tracker resolve. A trailing [`Value::Unknown`] is
    /// dropped, so the vector is as long as the last argument known. Empty
    /// past a bound on the memory all calls' arguments take, which only a
    /// file made to exhaust it reaches.
    pub args: Vec<Value>,
}

/// Where a call or syscall goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Target {
    /// A syscall, by its number, `None` when the walk could not tell the
    /// number; resolve its name with [`Binary::syscall`](crate::Binary::syscall).
    Syscall(Option<u64>),
    /// A Linux `socketcall` with the physical syscall number and, when known,
    /// the socket operation. For a known operation, [`Call::args`] contains
    /// the unpacked operation arguments.
    Socketcall {
        /// The kernel syscall number for the multiplexed entry point.
        number: u64,
        /// The operation selected by the first syscall argument, when known.
        operation: Option<&'static str>,
    },
    /// A call that reaches an import, through its slot or through a stub
    /// that only jumps through the slot: the index into
    /// [`Binary::imports`](crate::Binary::imports).
    Import(usize),
    /// A direct call to this address in the binary.
    Addr(u64),
    /// An indirect call, or one whose target could not be resolved.
    Unknown,
}

/// The value an argument carries.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    /// Not a constant the tracker could follow.
    Unknown,
    /// A constant integer, zero-extended to 64 bits. A constant below the
    /// first page (0x1000) is always an integer, never a pointer.
    Int(u64),
    /// A pointer, and the bytes it points at that the tracker could read:
    /// from the file for a mapped address, or from the stack model for a
    /// pointer into the current frame.
    Mem {
        /// The pointer, when it is a fixed address; `None` for a stack pointer.
        addr: Option<u64>,
        /// The bytes behind it, `None` where a byte's value is unknown.
        /// Trailing unknown bytes are dropped.
        bytes: Vec<Option<u8>>,
    },
}

/// The calls and syscalls of `bin`, given its recovered `funcs`, in address
/// order. Empty for an architecture whose arguments binform does not yet
/// track: every architecture but x86, x86-64, 32-bit Arm and AArch64.
#[must_use]
pub fn calls(bin: &Binary<'_>, funcs: &Recovery) -> Vec<Call> {
    walked(bin, funcs, None)
}

/// What [`calls`] returns, for a caller with threads to spare.
///
/// The functions are cut into pieces. `spread` is told how many there are
/// and handed what walks the piece of any number below that; it has that
/// run for the pieces it likes, on the threads it likes, and returns when
/// they are done. A piece it leaves out is walked here afterwards, so the
/// calls are the same whatever it does.
///
/// The pieces between them take no more memory or work than [`calls`]
/// bounds its own by; past that they stop, and the rest is walked here.
#[must_use]
pub fn calls_in_pieces(
    bin: &Binary<'_>,
    funcs: &Recovery,
    spread: impl Fn(usize, &(dyn Fn(usize) + Sync)),
) -> Vec<Call> {
    walked(bin, funcs, Some(&spread))
}

/// What a caller of [`calls_in_pieces`] runs the pieces with.
type Spread<'s> = &'s dyn Fn(usize, &(dyn Fn(usize) + Sync));

/// The calls of `bin`'s `funcs`, by its architecture's tracker.
fn walked(bin: &Binary<'_>, funcs: &Recovery, spread: Option<Spread<'_>>) -> Vec<Call> {
    let Some(arch) = bin.arch else {
        return Vec::new();
    };
    match arch {
        Arch::X86 => run(bin, arch, funcs, spread, || {
            x86::X86::new(32, x86::Convention::STACK)
        }),
        Arch::X86_64 => {
            let platform = match bin.format {
                Format::Pe => x86::Convention::WINDOWS,
                Format::Elf | Format::MachO => x86::Convention::SYSV,
            };
            run(bin, arch, funcs, spread, || x86::X86::new(64, platform))
        }
        Arch::Arm => run(bin, arch, funcs, spread, || arm::Arm::new(bin)),
        Arch::Arm64 => run(bin, arch, funcs, spread, || arm64::Arm64::new(bin)),
        Arch::RiscV32 | Arch::RiscV64 => {
            run(bin, arch, funcs, spread, || riscv::RiscV::new(bin, arch))
        }
        Arch::Mips
        | Arch::MipsEl
        | Arch::Mips64
        | Arch::Mips64El
        | Arch::MipsR6
        | Arch::MipsR6El
        | Arch::Mips64R6
        | Arch::Mips64R6El => run(bin, arch, funcs, spread, || mips::Mips::new(bin, arch)),
        _ => Vec::new(),
    }
}

/// One architecture's value tracking: what each instruction does to the
/// value model.
pub(crate) trait Tracker<'a> {
    /// The stack pointer's register number.
    fn sp(&self) -> u32;
    /// Bytes in a pointer.
    fn pointer(&self) -> u8;
    /// Start walking a function's `code`, which is mapped at `start`. `go`
    /// says the function passes arguments as Go does.
    fn begin(&mut self, code: &'a [u8], start: u64, go: bool);
    /// Control may arrive here from elsewhere: forget any state carried
    /// from the instructions before.
    fn reset(&mut self);
    /// Model the instruction `at` bytes into the code, mapped at `addr`.
    fn step(&mut self, state: &mut State<'_>, at: usize, addr: u64) -> Step;
}

/// The calls of `bin`'s `funcs`, walked with the trackers `tracker` makes,
/// in pieces first where `spread` runs them.
fn run<'a, T: Tracker<'a>>(
    bin: &'a Binary<'_>,
    arch: Arch,
    funcs: &Recovery,
    spread: Option<Spread<'_>>,
    tracker: impl Fn() -> T + Sync,
) -> Vec<Call> {
    let memory = Memory::for_arch(&bin.segments, arch);
    let targets = Targets::new(bin, funcs);
    // Each byte once, however many segments claim it.
    let code = memory
        .spans()
        .filter(|span| span.executable)
        .fold(0, |code: usize, span| code.saturating_add(span.bytes.len()));
    let decoded = decoded(funcs);
    let mut shared = Shared {
        decoded: &decoded,
        walked: Set::default(),
        found: Vec::new(),
        cost: 0,
        args: code.saturating_mul(ARGS_PER_CODE_BYTE).max(LEAST_ARGS),
        tight: None,
    };
    let pieces: Vec<OnceLock<Found>> = funcs
        .functions
        .chunks(PIECE)
        .map(|_| OnceLock::new())
        .collect();
    if let Some(spread) = spread {
        // What the pieces may take between them: the memory the calls may.
        let room = AtomicUsize::new(shared.args);
        spread(pieces.len(), &|piece| {
            let functions = funcs.functions.chunks(PIECE).nth(piece);
            let (Some(functions), Some(found)) = (functions, pieces.get(piece)) else {
                return;
            };
            found.get_or_init(|| {
                let mut tracker = tracker();
                // Room for the direct calls recovery found, made once: the
                // walk finds those and few more.
                let direct = |function: &Function| {
                    let calls = function.refs.iter().filter(|r| r.kind == RefKind::Call);
                    calls.count()
                };
                let direct: usize = functions.iter().map(direct).sum();
                let mut alone = Alone {
                    decoded: &decoded,
                    room: &room,
                    held: 0,
                    found: Found {
                        adopted: Vec::new(),
                        calls: Vec::with_capacity(direct.min(PIECE_CALLS)),
                        ends: Vec::with_capacity(functions.len()),
                    },
                    spent: false,
                };
                for function in functions {
                    walk(&memory, &targets, funcs, function, &mut tracker, &mut alone);
                    if alone.spent {
                        break;
                    }
                    let end = (alone.found.adopted.len(), alone.found.calls.len());
                    alone.found.ends.push(end);
                }
                room.fetch_add(alone.held, Ordering::Relaxed);
                alone.found
            });
        });
    }
    // Room for the calls the pieces hold, made once: grown as they came,
    // they were copied over and over.
    let held = pieces.iter().filter_map(OnceLock::get);
    let held = held.map(|found| found.calls.len()).sum();
    shared.found.reserve(held);
    let mut tracker = tracker();
    for (functions, piece) in funcs.functions.chunks(PIECE).zip(pieces) {
        let found = piece.into_inner().unwrap_or_default();
        let mut calls = found.calls.into_iter();
        let mut ends = found.ends.iter();
        let (mut adopted_from, mut calls_from) = (0_usize, 0_usize);
        for function in functions {
            let Some(&(adopted_end, calls_end)) = ends.next() else {
                walk(
                    &memory,
                    &targets,
                    funcs,
                    function,
                    &mut tracker,
                    &mut shared,
                );
                continue;
            };
            let adopted = found.adopted.get(adopted_from..adopted_end);
            let adopted = adopted.unwrap_or_default();
            let own = calls.by_ref().take(calls_end.saturating_sub(calls_from));
            (adopted_from, calls_from) = (adopted_end, calls_end);
            // Its walk met nothing an earlier function's had: this is what
            // it would have found in its turn.
            if adopted.iter().any(|a| shared.walked.contains(a)) {
                own.for_each(drop);
                walk(
                    &memory,
                    &targets,
                    funcs,
                    function,
                    &mut tracker,
                    &mut shared,
                );
            } else {
                shared.walked.extend(adopted.iter().copied());
                own.for_each(|call| shared.record(call));
            }
        }
    }
    shared.kept()
}

/// The code some function decoded, as sorted, disjoint ranges.
fn decoded(funcs: &Recovery) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = funcs.runs.values().flatten().copied().collect();
    runs.sort_unstable();
    let mut decoded: Vec<(u64, u64)> = Vec::with_capacity(runs.len());
    for (start, end) in runs {
        match decoded.last_mut() {
            Some(last) if last.1 >= start => last.1 = last.1.max(end),
            _ => decoded.push((start, end)),
        }
    }
    decoded
}

/// Whether `addr` is in one of the `decoded` ranges.
fn is_decoded(decoded: &[(u64, u64)], addr: u64) -> bool {
    let below = decoded.partition_point(|&(start, _)| start <= addr);
    below
        .checked_sub(1)
        .and_then(|i| decoded.get(i))
        .is_some_and(|&(_, end)| addr < end)
}

/// What a walk asks and tells as it goes.
trait Walked {
    /// Whether the walk may step `addr`, which is not its function's code.
    fn adopt(&mut self, addr: u64) -> bool;
    /// Take a call the walk found.
    fn record(&mut self, call: Call);
}

/// What the walks of a binary's functions share.
struct Shared<'d> {
    /// The code some function decoded.
    decoded: &'d [(u64, u64)],
    /// The addresses of code no function decoded that a walk has stepped.
    walked: Set<u64>,
    /// The calls found, in the order the walks came to them, while the
    /// arguments of all of them fit in memory: a site more than one
    /// function walks is here once for each.
    found: Vec<Call>,
    /// The memory the arguments of those take.
    cost: usize,
    /// Bytes of memory the arguments of the calls kept may take.
    args: usize,
    /// The calls kept once not all that were found fit.
    tight: Option<Tight>,
}

/// The call sites kept when memory for their arguments runs short, each
/// decided on as the walks came to it.
struct Tight {
    /// The call sites, by address.
    kept: Map<u64, Call>,
    /// Bytes of memory left for their arguments.
    left: usize,
}

impl Tight {
    /// Keep `call` if its site has none, or one whose arguments resolved
    /// less: without its arguments when a new site's do not fit in the
    /// memory left, and not at all when a known site's do not.
    fn record(&mut self, mut call: Call) {
        let cost = footprint(&call);
        match self.kept.entry(call.addr) {
            Entry::Vacant(slot) => {
                match self.left.checked_sub(cost) {
                    Some(left) => self.left = left,
                    None => call.args = Vec::new(),
                }
                slot.insert(call);
            }
            Entry::Occupied(mut slot) => {
                let room = self.left.saturating_add(footprint(slot.get()));
                if richness(&call) > richness(slot.get())
                    && let Some(left) = room.checked_sub(cost)
                {
                    self.left = left;
                    slot.insert(call);
                }
            }
        }
    }
}

/// What the walks of one piece's functions found, each on its own.
#[derive(Default)]
struct Found {
    /// The addresses of code no function decoded that they stepped, one
    /// function's after another's.
    adopted: Vec<u64>,
    /// Their calls, in the order they came to them. One list for the piece:
    /// a list for each function was grown from nothing a quarter of a
    /// million times in a large binary, and the allocator's locks, more
    /// than the walks, set how long its 128 threads took.
    calls: Vec<Call>,
    /// For each function walked, where its part of each list ends.
    ends: Vec<(usize, usize)>,
}

/// A function walked as if no other had been: right when its walk steps no
/// address an earlier function's walk adopted.
struct Alone<'s> {
    /// The code some function decoded.
    decoded: &'s [(u64, u64)],
    /// Bytes left for what all such walks hold until they are checked.
    room: &'s AtomicUsize,
    /// Bytes of the room this walk's piece has taken and not used.
    held: usize,
    found: Found,
    /// The room ran out: what was found is not the whole of it.
    spent: bool,
}

impl Alone<'_> {
    /// Use `cost` bytes of the room, if they are there: of what the piece
    /// holds, else of a [`GRANT`] more, or of what is left when that is less.
    fn pay(&mut self, cost: usize) -> bool {
        if self.spent {
            return false;
        }
        if let Some(left) = self.held.checked_sub(cost) {
            self.held = left;
            return true;
        }
        let want = GRANT.max(cost);
        let mut room = self.room.load(Ordering::Relaxed);
        loop {
            let held = self.held.saturating_add(room.min(want));
            let Some(left) = held.checked_sub(cost) else {
                self.spent = true;
                return false;
            };
            let rest = room.saturating_sub(want);
            let taken =
                self.room
                    .compare_exchange_weak(room, rest, Ordering::Relaxed, Ordering::Relaxed);
            match taken {
                Ok(_) => {
                    self.held = left;
                    return true;
                }
                Err(now) => room = now,
            }
        }
    }
}

impl Walked for Alone<'_> {
    /// Any address no function decoded, as the first walk to reach it would
    /// be told. Each costs what a byte of code brings, so that such walks
    /// step no more of that code between them than there is code: functions
    /// that overlap would each step all they share.
    fn adopt(&mut self, addr: u64) -> bool {
        let may = !is_decoded(self.decoded, addr) && self.pay(ARGS_PER_CODE_BYTE);
        if may {
            self.found.adopted.push(addr);
        }
        may
    }

    /// Kept with its arguments while the room lasts: its turn decides what
    /// of them stays.
    fn record(&mut self, call: Call) {
        if self.pay(footprint(&call).saturating_add(size_of::<Call>())) {
            self.found.calls.push(call);
        }
    }
}

impl Walked for Shared<'_> {
    /// Only when no function decoded `addr` and no walk has stepped it, so
    /// each such address costs one step for all walks.
    fn adopt(&mut self, addr: u64) -> bool {
        !is_decoded(self.decoded, addr) && self.walked.insert(addr)
    }

    /// Record `call`. Recovered functions can overlap, so one instruction
    /// may be walked from several of them; an address is one call site, so
    /// a single record is kept per address: the one whose arguments the
    /// richest walk resolved, the first of those equally rich. A call whose
    /// arguments do not fit in the memory left is recorded without them.
    ///
    /// While the arguments of every call found fit, memory chooses
    /// nothing: the calls are only listed, and [`Self::kept`] picks one
    /// for each address when all are in. A table by address filled as a
    /// million calls came, each a miss of the cache, and sorted at the
    /// end, took three times as long (0.33 s of a Frida binding's 0.45 s
    /// on the thread that gathers them).
    fn record(&mut self, call: Call) {
        if let Some(tight) = &mut self.tight {
            tight.record(call);
            return;
        }
        let cost = self.cost.saturating_add(footprint(&call));
        if cost <= self.args {
            self.cost = cost;
            self.found.push(call);
            return;
        }
        // From here on the order the calls came in decides what is kept:
        // those listed are gone through in it, as they would have been.
        let mut tight = Tight {
            kept: Map::default(),
            left: self.args,
        };
        std::mem::take(&mut self.found)
            .into_iter()
            .chain(once(call))
            .for_each(|call| tight.record(call));
        self.tight = Some(tight);
    }
}

impl Shared<'_> {
    /// The calls kept, in address order.
    fn kept(self) -> Vec<Call> {
        let found: Vec<Call> = match self.tight {
            Some(tight) => tight.kept.into_values().collect(),
            None => self.found,
        };
        if found.is_sorted_by(|a, b| a.addr < b.addr) {
            return found;
        }
        // The records are put in order by their addresses alone, and each
        // kept is then moved once: sorting the records themselves, a Frida
        // binding's million, moved all of each many times over, 0.28 s on
        // the thread that gathers them.
        //
        // Stable, so that the records of an address stay in the order they
        // came in, which they nearly are in already; then the richest of
        // each address is kept, the first of those equally rich.
        let mut order: Vec<(u64, usize)> = found
            .iter()
            .enumerate()
            .map(|(at, call)| (call.addr, at))
            .collect();
        order.sort_by_key(|&(addr, _)| addr);
        let richness_at = |at: usize| found.get(at).map(richness);
        order.dedup_by(|later, first| {
            let same = later.0 == first.0;
            if same && richness_at(later.1) > richness_at(first.1) {
                first.1 = later.1;
            }
            same
        });
        let mut found: Vec<Option<Call>> = found.into_iter().map(Some).collect();
        order
            .into_iter()
            .filter_map(|(_, at)| found.get_mut(at)?.take())
            .collect()
    }
}

/// The memory a call's arguments take, in bytes.
fn footprint(call: &Call) -> usize {
    let pointed = call.args.iter().map(|value| match value {
        Value::Mem { bytes, .. } => bytes.capacity().saturating_mul(size_of::<Option<u8>>()),
        _ => 0,
    });
    let values = call.args.capacity().saturating_mul(size_of::<Value>());
    pointed.fold(values, usize::saturating_add)
}

/// How much a site's arguments resolved, for choosing between records of the
/// same address: the count of known arguments, then the bytes known behind
/// their pointers.
fn richness(call: &Call) -> (usize, usize) {
    let known = call.args.iter().filter(|v| **v != Value::Unknown).count();
    let bytes = call
        .args
        .iter()
        .map(|v| match v {
            Value::Mem { bytes, .. } => bytes.iter().filter(|b| b.is_some()).count(),
            _ => 0,
        })
        .sum();
    (known, bytes)
}

/// Walk one function's blocks, telling `shared` the calls it makes.
fn walk<'a, T: Tracker<'a>>(
    memory: &Memory<'a>,
    targets: &Targets<'_>,
    funcs: &Recovery,
    function: &Function,
    tracker: &mut T,
    shared: &mut impl Walked,
) {
    let joins = joins(memory, targets, funcs, function);
    let Some(&start) = joins.first() else {
        return;
    };
    let Some(code) = memory.code(start) else {
        return;
    };
    // Every block lies within `size` bytes of the lowest, and no join lies
    // below that block.
    let end = start.saturating_add(function.size);
    // What recovery decoded in the function, where it says: a recovery
    // built by hand walks the whole span.
    let span = [(start, end)];
    let runs = funcs
        .runs
        .get(&function.entry)
        .map_or(span.as_slice(), Vec::as_slice);
    let mut runs = runs.iter().copied().peekable();
    let linear = funcs.linear.binary_search(&function.entry).is_ok();
    let go = targets.bin.go.contains(&function.entry);
    tracker.begin(code, start, go);
    let mut state = State::new(memory, tracker.sp(), tracker.pointer());
    let mut addr = start;
    // Whether the walk came to `addr` from the instruction before it.
    let mut ran_on = false;
    // The walk only moves forward: the joins not yet passed.
    let mut joins = joins.iter().copied().peekable();
    while addr < end {
        while runs.next_if(|&(_, run_end)| run_end <= addr).is_some() {}
        let own = runs.peek().is_some_and(|&(run_start, _)| run_start <= addr);
        if !own && !(ran_on && shared.adopt(addr)) {
            // Skip to the function's next code, where control arrives from
            // elsewhere.
            let Some(&(run_start, _)) = runs.peek() else {
                break;
            };
            addr = run_start;
            ran_on = false;
            state.reset();
            tracker.reset();
            continue;
        }
        while joins.next_if(|&join| join < addr).is_some() {}
        if joins.next_if_eq(&addr).is_some() {
            state.reset();
            tracker.reset();
        }
        let at = usize::try_from(addr.wrapping_sub(start)).unwrap_or(usize::MAX);
        let step = if at < code.len() {
            tracker.step(&mut state, at, addr)
        } else {
            Step::stop(1)
        };
        let next = addr.saturating_add(u64::from(step.len.max(1)));
        ran_on = !matches!(step.then, Then::Barrier);
        addr = match step.then {
            Then::Next => next,
            Then::Site(site) => {
                shared.record(targets.resolve(addr, site));
                next
            }
            // A stated function is read in a line: what follows a jump or a
            // return is code control arrives at from elsewhere.
            Then::Barrier if linear => {
                state.reset();
                tracker.reset();
                next
            }
            Then::Barrier => {
                while joins.next_if(|&join| join < next).is_some() {}
                match joins.peek() {
                    Some(&join) => join,
                    None => break,
                }
            }
        };
    }
}

/// Where control may arrive in `function` from elsewhere: its entry, its
/// landing pads, and every branch, jump or jump-table target in its own code
/// (a jump to another function's entry is a tail call, a jump through an
/// import slot leaves the image). In address order, each once.
fn joins(
    memory: &Memory<'_>,
    targets: &Targets<'_>,
    funcs: &Recovery,
    function: &Function,
) -> Vec<u64> {
    let entry = function.entry;
    // Recovered blocks lie within `size` bytes of the entry, either side.
    let near = entry.saturating_sub(function.size)..entry.saturating_add(function.size);
    let jumps = function
        .refs
        .iter()
        .filter(|r| matches!(r.kind, RefKind::Branch | RefKind::Jump | RefKind::Case))
        .filter_map(|r| match r.to {
            Dest::Code(to) => Some(to),
            Dest::Slot { .. } => None,
        })
        .filter(|&to| near.contains(&to));
    let mut jumps: Vec<u64> = jumps.collect();
    // Each target once before it is looked up: loops and shared exits name
    // the same few many times, and the searches were most of this.
    jumps.sort_unstable();
    jumps.dedup();
    jumps.retain(|&to| (to == entry || funcs.function(to).is_none()) && memory.is_code(to));
    let pads = targets.pads.get(&entry).into_iter().flatten().copied();
    let mut joins: Vec<u64> = once(entry).chain(jumps).chain(pads).collect();
    joins.sort_unstable();
    joins.dedup();
    joins
}

/// What a raw call target resolves to, built once per [`calls`].
struct Targets<'b> {
    bin: &'b Binary<'b>,
    /// Stub entry to the index of the import it jumps to.
    stubs: Map<u64, usize>,
    /// Function entry to its landing pads.
    pads: Map<u64, Vec<u64>>,
    /// Rebased slot address to internal target address (e.g., static-PIE GOT).
    rebased: Map<u64, u64>,
}

impl<'b> Targets<'b> {
    fn new(bin: &'b Binary<'b>, funcs: &Recovery) -> Self {
        let stubs = funcs
            .stubs
            .iter()
            .filter_map(|(&entry, &slot)| Some((entry, bin.import(slot)?.0)))
            .collect();
        let mut pads: Map<u64, Vec<u64>> = Map::default();
        for handler in &bin.handlers {
            pads.entry(handler.function).or_default().push(handler.addr);
        }
        let rebased = bin.rebased.iter().copied().collect();
        Self {
            bin,
            stubs,
            pads,
            rebased,
        }
    }

    /// The call a site the tracker found makes.
    fn resolve(&self, addr: u64, site: Site) -> Call {
        let mut args = site.args;
        while matches!(args.last(), Some(Value::Unknown)) {
            args.pop();
        }
        // Kept with the call: not the room the unknown arguments took.
        args.shrink_to_fit();
        let target = match site.raw {
            RawTarget::Syscall(number) => Target::Syscall(number),
            RawTarget::Socketcall { number, operation } => Target::Socketcall { number, operation },
            RawTarget::Call(to) => self
                .stubs
                .get(&to)
                .copied()
                .or_else(|| Some(self.bin.import(to)?.0))
                .map_or(Target::Addr(to), Target::Import),
            RawTarget::Slot(slot) => self
                .bin
                .import(slot)
                .map(|(index, _)| Target::Import(index))
                .or_else(|| self.rebased.get(&slot).copied().map(Target::Addr))
                .unwrap_or(Target::Unknown),
            RawTarget::Indirect => Target::Unknown,
        };
        Call { addr, target, args }
    }
}

/// The values the registers `regs` carry, up to the last that is known, in a
/// vector with room for no more: what [`Targets::resolve`] makes of a site's
/// arguments. A tracker that reads them into a vector first leaves it a
/// longer one to cut down, which the allocator moves: once for every call in
/// the binary.
pub(crate) fn known(state: &State<'_>, regs: &[u32]) -> Vec<Value> {
    let last = regs.iter().rposition(|&r| state.get(r) != Val::Unknown);
    let regs = last.and_then(|last| regs.get(..=last)).unwrap_or_default();
    let mut args = Vec::with_capacity(regs.len());
    args.extend(regs.iter().map(|&r| state.value(r)));
    args
}

/// A site the tracker found, before its target is resolved against the
/// binary's imports.
pub(crate) struct Site {
    pub(crate) raw: RawTarget,
    pub(crate) args: Vec<Value>,
}

pub(crate) enum RawTarget {
    /// A syscall, by its number when known.
    Syscall(Option<u64>),
    /// A multiplexed Linux socket syscall.
    Socketcall {
        number: u64,
        operation: Option<&'static str>,
    },
    /// A direct call to this address.
    Call(u64),
    /// A call through the pointer stored at this address.
    Slot(u64),
    /// A call through a register or a computed address.
    Indirect,
}

/// What a tracker returns for one instruction: its length, and what comes
/// after it.
pub(crate) struct Step {
    len: u32,
    then: Then,
}

/// Where control goes after an instruction.
enum Then {
    /// On to the next instruction.
    Next,
    /// On to the next instruction, past the call or syscall this one is.
    Site(Site),
    /// Nowhere the walk follows (a jump, return or trap): it resumes at the
    /// next join.
    Barrier,
}

impl Step {
    pub(crate) const fn go(len: u32) -> Self {
        Self {
            len,
            then: Then::Next,
        }
    }

    pub(crate) const fn stop(len: u32) -> Self {
        Self {
            len,
            then: Then::Barrier,
        }
    }

    pub(crate) const fn site(len: u32, site: Site) -> Self {
        Self {
            len,
            then: Then::Site(site),
        }
    }

    /// A syscall whose number register holds `number`, passing `args`.
    pub(crate) fn syscall(len: u32, number: Val, args: Vec<Value>) -> Self {
        let number = match number {
            Val::Int(n) => Some(n),
            _ => None,
        };
        Self::site(
            len,
            Site {
                raw: RawTarget::Syscall(number),
                args,
            },
        )
    }
}

/// The step for an instruction whose control flow binform's decoder told,
/// on an architecture whose calls pass arguments in registers `args` and
/// may change the registers `clobbered` and the frame below the stack
/// pointer. `None` for an instruction that goes on to the next, whose
/// effect on the values the tracker models.
pub(crate) fn flow(
    state: &mut State<'_>,
    insn: &Insn,
    args: &[u32],
    clobbered: &[u32],
) -> Option<Step> {
    let raw = match insn.flow {
        Flow::Next => return None,
        Flow::Call(to) => RawTarget::Call(to),
        Flow::CallSlot(slot) => RawTarget::Slot(slot),
        Flow::CallIndirect | Flow::CallRegister(_) => RawTarget::Indirect,
        // A conditional branch, or a return or jump that may not be taken:
        // on the way on, it changed nothing.
        Flow::Branch(_) => return Some(Step::go(insn.len)),
        _ if insn.falls => return Some(Step::go(insn.len)),
        Flow::Jump(_)
        | Flow::JumpSlot(_)
        | Flow::JumpMemory(_)
        | Flow::JumpRegister(_)
        | Flow::JumpIndirect
        | Flow::JumpAdd { .. }
        | Flow::JumpTable { .. }
        | Flow::Return
        | Flow::Stop
        | Flow::Invalid => return Some(Step::stop(insn.len)),
    };
    let site = Site {
        raw,
        args: known(state, args),
    };
    for &reg in clobbered {
        state.clear(reg);
    }
    state.forget_below_sp();
    Some(Step::site(insn.len, site))
}
