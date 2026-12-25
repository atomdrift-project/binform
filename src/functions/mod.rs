//! Function discovery and control-flow graphs.

mod ahead;
pub(crate) mod table;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub(crate) use crate::functions::ahead::Lead;
pub use crate::functions::ahead::Presweep;
#[cfg(test)]
pub(crate) use crate::functions::ahead::TALLY;
use crate::functions::table::Tracker;
use crate::hash::{Keyed, Map, Set};
use crate::isa::{Decoder, Flow, Insn, Mem, Memory, Near, Note};
use crate::{Arch, Binary, Dest, Found, Function, Limits, Origin, Recovery, Ref, RefKind};

/// Functions that never return, by name: a call to one ends its basic block.
const NORETURN: &[&str] = &[
    "ExitProcess",
    "ExitThread",
    "FatalExit",
    "FreeLibraryAndExitThread",
    "RaiseException",
    "RtlRaiseException",
    "_Exit",
    "__assert_fail",
    "__assert_rtn",
    "__cxa_throw",
    "__libc_init",
    "__libc_start_main",
    "__stack_chk_fail",
    "__uClibc_main",
    "_exit",
    "abort",
    "err",
    "errc",
    "errx",
    "exit",
    // Go's runtime: panics, fatal errors and the bounds-check failures the
    // compiler calls (whose padding after the call is no code).
    "runtime.abort",
    "runtime.exit",
    "runtime.fatal",
    "runtime.fatalpanic",
    "runtime.fatalthrow",
    "runtime.gopanic",
    "runtime.goPanicExtendIndex",
    "runtime.goPanicExtendIndexU",
    "runtime.goPanicExtendSlice3Acap",
    "runtime.goPanicIndex",
    "runtime.goPanicIndexU",
    "runtime.goPanicSlice3Acap",
    "runtime.goPanicSlice3Alen",
    "runtime.goPanicSliceAcap",
    "runtime.goPanicSliceAlen",
    "runtime.goPanicSliceB",
    "runtime.goexit0",
    "runtime.panicIndex",
    "runtime.panicIndexU",
    "runtime.panicSlice3Acap",
    "runtime.panicSlice3Alen",
    "runtime.panicSlice3B",
    "runtime.panicSlice3C",
    "runtime.panicSliceAcap",
    "runtime.panicSliceAlen",
    "runtime.panicSliceB",
    "runtime.panicSliceConvert",
    "runtime.panicdivide",
    "runtime.panicdottypeE",
    "runtime.panicdottypeI",
    "runtime.panicmem",
    "runtime.panicmemAddr",
    "runtime.panicnildottype",
    "runtime.panicshift",
    "runtime.panicunsafeslicelen",
    "runtime.panicwrap",
    "runtime.throw",
];

/// How deep a call chain the walk that decides whether a call returns
/// follows (`_start_c` -> `__libc_start_main` -> `exit` -> `_Exit`).
const RETURN_DEPTH: u8 = 6;

/// The most instructions that walk decodes in one function.
const RETURN_WALK: usize = 1 << 12;

/// The share of the instruction budget, one part in this many, that the
/// walks deciding whether calls return may spend between them.
const RETURN_SHARE: usize = 4;

/// The most instructions a stub runs before its jump through a slot: up to
/// five of padding or of the address arithmetic that finds the slot (on
/// 64-bit PowerPC, a TOC save and restore around the load as well).
const STUB_INSNS: usize = 6;

/// How far back, in bytes, a call the sweep finds is taken for a literal
/// word rather than code: no function calls just behind itself.
const NEAR_BEHIND: u64 = 16;

/// C runtime start routines, and which of their arguments is `main`.
const STARTS: [(&str, usize); 3] = [
    ("__libc_start_main", 0),
    ("__uClibc_main", 0),
    // Bionic: `__libc_init(raw_args, onexit, main, structors)`.
    ("__libc_init", 2),
];

/// `name` as C spells it: Mach-O prefixes C names with `_`; decorated 32-bit
/// Windows names end in `@N`.
fn c_names(name: &str) -> [&str; 2] {
    let name = name.split('@').next().unwrap_or(name);
    [name, name.strip_prefix('_').unwrap_or(name)]
}

/// The least references recovery keeps before it stops; past this, as many
/// as there are bytes of code. A real binary makes one every ten bytes or
/// so, but functions that overlap repeat each other's, and jumps that share
/// a table repeat its cases: a small file could claim gigabytes of them.
const LEAST_REFS: usize = 1 << 16;

/// Register values kept for a function's blocks still to walk. Blocks past
/// it start knowing none, as landing pads do: a run of short branches would
/// else copy every register's value for each two bytes of code.
const PENDING_VALUES: usize = 1 << 20;

/// Name bytes copied from imports to the thunks that reach them: every
/// thunk may jump through the slot of one import with a long name.
const THUNK_NAME_BYTES: usize = 32 << 20;

/// Whether `name` is a function that never returns.
fn never_returns(name: &str) -> bool {
    c_names(name).iter().any(|name| NORETURN.contains(name))
}

/// Which argument is `main`, when `name` is a C runtime start routine.
fn main_argument(name: &str) -> Option<usize> {
    let names = c_names(name);
    STARTS
        .iter()
        .find_map(|&(start, argument)| names.contains(&start).then_some(argument))
}

/// What recovery knows about a function beyond [`Function`]: how it was
/// found, how its blocks connect, and the slot a stub jumps through.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Detail {
    /// Control-flow edges between blocks, including edges that leave the
    /// function (tail calls) and one per jump-table entry.
    pub(crate) edges: u32,
    /// The import slot the function only jumps through: a PLT entry, a
    /// Mach-O stub, an import thunk.
    pub(crate) thunk: Option<u64>,
    /// Every way its entry was found.
    pub(crate) found: Found,
}

/// Recover the functions of `image`, and each one's [`Detail`], in the same
/// (entry) order, using what of the sweep `ahead` holds.
pub(crate) fn recover<'a>(
    image: &'a Binary<'_>,
    limits: &Limits,
    ahead: Option<Lead<'_, 'a>>,
    stated: &[std::ops::Range<u64>],
) -> (Recovery, Vec<Detail>) {
    let Some(arch) = image.arch else {
        return (Recovery::default(), Vec::new());
    };
    let mut facts = Facts {
        memory: Memory::for_arch(&image.segments, arch),
        table_entries: limits.table_entries,
        imports: image
            .slots
            .iter()
            .map(|slot| (slot.slot, slot.import))
            .collect(),
        rebased: image.rebased.iter().copied().collect(),
        noreturn: Set::default(),
        handlers: Map::default(),
        starts: Map::default(),
        extents: Map::default(),
        stated: BTreeMap::new(),
    };
    // A stated function is kept when it is code from end to end and starts
    // at or past the end of the one before it.
    let mut ranges: Vec<(u64, u64)> = stated.iter().map(|r| (r.start, r.end)).collect();
    ranges.sort_unstable();
    let mut past = 0;
    for (start, end) in ranges {
        let within = facts
            .memory
            .code(start)
            .is_some_and(|code| code.len() as u64 >= end.saturating_sub(start));
        if start >= past && start < end && within && facts.stated.len() < limits.functions {
            facts.stated.insert(start, end);
            past = end;
        }
    }
    for extent in &image.extents {
        if extent.start < extent.end {
            let end = facts.extents.entry(extent.start).or_insert(extent.end);
            *end = (*end).max(extent.end);
        }
    }
    for handler in &image.handlers {
        facts
            .handlers
            .entry(handler.function)
            .or_default()
            .push(handler.addr);
    }
    for import in &image.slots {
        if never_returns(&import.name) {
            facts.noreturn.insert(import.slot);
        }
        if let Some(argument) = main_argument(&import.name) {
            facts.starts.insert(import.slot, argument);
        }
    }
    for seed in &image.seeds {
        if let Origin::Symbol(name) | Origin::Export(name) = &seed.origin {
            if never_returns(name) {
                facts.noreturn.insert(seed.addr);
            }
            if let Some(argument) = main_argument(name) {
                facts.starts.insert(seed.addr, argument);
            }
        }
    }
    // Each byte once, however many segments claim it.
    let refs = facts
        .memory
        .spans()
        .filter(|span| span.executable)
        .fold(0, |code: usize, span| code.saturating_add(span.bytes.len()))
        .max(LEAST_REFS);
    let mut work = Work::new(
        Arc::new(facts),
        Decoder::new(image, arch),
        limits.instructions,
        refs,
        Entries::Own(BTreeMap::new()),
    );
    work.return_budget = limits.instructions / RETURN_SHARE;

    // Every known start, then every call target a linear sweep finds: the
    // entry set is nearly complete before any function is explored, so which
    // jumps are tail calls does not depend on exploration order.
    for seed in &image.seeds {
        work.add_entry(seed.addr, Found::from(&seed.origin), limits.functions);
    }
    if let Entries::Own(entries) = &mut work.entries {
        for &start in work.facts.stated.keys() {
            entries.entry(start).or_insert(Found::STATED);
        }
    }
    let mut ahead = ahead;
    work.sweep(limits.functions, ahead.as_mut());
    // The sweep is over. Whoever swept its pieces may now explore, ahead of
    // their turn, the functions known so far: from here on each change to
    // the starts is kept, to tell which of those walks it reaches.
    if let Some(lead) = ahead.as_mut()
        && lead.explore_ahead(&work)
    {
        work.changed = Some(BTreeSet::new());
    }

    let mut functions = Vec::new();
    // The stated functions read in a line.
    let mut linear = Vec::new();
    let mut runs = Runs::default();
    // Each function's own runs.
    let mut decoded = Map::default();
    let (mut invalid, mut unresolved) = (0_u64, 0_u64);
    let mut queue: Vec<u64> = work.entries.starts().into_iter().rev().collect();
    let mut scanned = false;
    // Addresses code builds, kept for when everything called is explored.
    let mut noted = BTreeSet::new();
    // Where explored code jumps or branches to: block starts.
    let mut targets = Reached::default();
    loop {
        let Some(entry) = queue.pop() else {
            // An address code builds may be an integer that happens to fall
            // in code: one inside a function explored is no function's
            // start, unless code jumps there or it sets up a frame.
            if !noted.is_empty() {
                runs.settle();
                for pointer in std::mem::take(&mut noted) {
                    let frame = work
                        .facts
                        .memory
                        .code(pointer)
                        .is_some_and(|code| work.decoder.starts_frame(code));
                    if frame || targets.contains(&functions, pointer) || !runs.contains(pointer) {
                        queue.extend(work.add_entry(pointer, Found::POINTER, limits.functions));
                    }
                }
                continue;
            }
            // Last, functions reached only through a table of addresses in
            // data (a stripped static binary's callbacks).
            if scanned {
                break;
            }
            scanned = true;
            runs.settle();
            for pointer in data_pointers(image, arch, &work, &runs) {
                queue.extend(work.add_entry(pointer, Found::POINTER, limits.functions));
            }
            continue;
        };
        // A start another function absorbed is gone from the entries.
        if !work.entries.contains(entry) || work.explored.contains(&entry) {
            continue;
        }
        if work.truncated {
            break;
        }
        let stated = work.facts.stated.get(&entry).copied();
        let explored = if let Some(read) = stated.and_then(|end| work.read(entry, end)) {
            linear.push(entry);
            read
        } else if let Some(early) =
            ahead
                .as_mut()
                .and_then(|lead| lead.explored(entry))
                .filter(|early| {
                    let holds = work.holds(early);
                    #[cfg(test)]
                    ahead::tally(holds);
                    holds
                })
        {
            work.adopt(entry, early)
        } else {
            work.explore(entry)
        };
        for target in explored.calls {
            queue.extend(work.add_entry(target, Found::CALL, limits.functions));
        }
        for main in explored.mains {
            queue.extend(work.add_entry(main, Found::MAIN, limits.functions));
        }
        for tail in explored.tails {
            queue.extend(work.add_entry(tail, Found::TAIL_CALL, limits.functions));
        }
        for pointer in explored.pointers {
            if work.entries.contains(pointer) {
                work.add_entry(pointer, Found::POINTER, limits.functions);
            } else {
                noted.insert(pointer);
            }
        }
        for &(start, end) in &explored.runs {
            runs.insert(start, end);
        }
        decoded.insert(explored.function.entry, explored.runs);
        invalid = invalid.saturating_add(explored.invalid);
        unresolved = unresolved.saturating_add(explored.unresolved);
        functions.push((explored.function, explored.detail));
    }
    // Callers explored after a function add to how it was found. A name
    // comes from a symbol, then an export, then the import a thunk reaches.
    let mut names: Map<u64, &str> = Map::default();
    for seed in &image.seeds {
        if let Origin::Export(name) = &seed.origin
            && !name.is_empty()
        {
            names.entry(seed.addr).or_insert(name);
        }
    }
    for seed in &image.seeds {
        if let Origin::Symbol(name) = &seed.origin
            && !name.is_empty()
        {
            names.insert(seed.addr, name);
        }
    }
    let mut thunk_names = THUNK_NAME_BYTES;
    for (function, detail) in &mut functions {
        detail.found = work.entries.get(function.entry).unwrap_or_default();
        function.name = names
            .get(&function.entry)
            .copied()
            .or_else(|| {
                let (_, import) = image.import(detail.thunk?)?;
                thunk_names = thunk_names.checked_sub(import.name.len())?;
                Some(import.name.as_str())
            })
            .map(str::to_owned);
    }
    // Each entry is explored once.
    functions.sort_unstable_by_key(|(function, _)| function.entry);
    let stubs = functions
        .iter()
        .filter_map(|(function, detail)| Some((function.entry, detail.thunk?)))
        .collect();
    let (functions, details) = functions.into_iter().unzip();
    linear.sort_unstable();
    runs.settle();
    let recovered = Recovery {
        functions,
        code: image
            .segments
            .iter()
            .filter(|segment| segment.executable)
            .map(|segment| segment.bytes.len() as u64)
            .fold(0, u64::saturating_add),
        covered: runs.bytes(),
        invalid,
        unresolved,
        truncated: work.truncated,
        stubs,
        runs: decoded,
        linear,
    };
    (recovered, details)
}

/// Code addresses data holds where nothing recovered reaches: aligned
/// words in the segments that are not code, each pointing at code no
/// function covers that sets up a frame (as only a function's first
/// instructions do). Not on Arm: a pointer to Thumb code carries bit 0, and
/// an even word into Thumb code is no function's address.
fn data_pointers(image: &Binary<'_>, arch: Arch, work: &Work<'_>, runs: &Runs) -> Vec<u64> {
    if arch == Arch::Arm {
        return Vec::new();
    }
    let width = usize::from(arch.address_width());
    let big = arch.big_endian();
    let align = work.decoder.alignment();
    let mut found = BTreeSet::new();
    // The addresses from the first byte of code to the last. Most words are
    // no code address, and most of those lie outside these (small integers,
    // pointers to data): asked first, it spares them the search for their
    // segment, which was most of this scan.
    let code = work.facts.memory.spans().filter(|span| span.executable);
    let (first, last) = code.fold((u64::MAX, 0), |(first, last), span| {
        let end = span.addr.saturating_add(span.bytes.len() as u64);
        (first.min(span.addr), last.max(end.saturating_sub(1)))
    });
    let mut candidate = |value: u64| {
        if value.is_multiple_of(align)
            && first <= value
            && value <= last
            && let Some(code) = work.facts.memory.code(value)
            && !work.entries.contains(value)
            && !found.contains(&value)
            && work.decoder.starts_frame(code)
            && !runs.contains(value)
        {
            found.insert(value);
        }
    };
    // Slots the loader fills (RELA's `RELATIVE`, whose slot holds zero).
    for &(_, value) in &image.rebased {
        candidate(value);
    }
    // Each byte once, however many segments claim it.
    for segment in work.facts.memory.spans().filter(|span| !span.executable) {
        // Words aligned in the address space; a segment that ends the
        // address space has none past its last aligned one.
        let skip = segment
            .addr
            .checked_next_multiple_of(width as u64)
            .map_or(u64::MAX, |aligned| aligned.wrapping_sub(segment.addr));
        let Some(words) = segment
            .bytes
            .get(usize::try_from(skip).unwrap_or(usize::MAX)..)
        else {
            continue;
        };
        for word in words.chunks_exact(width) {
            let value = match (width, big) {
                (8, false) => word.try_into().map(u64::from_le_bytes),
                (8, true) => word.try_into().map(u64::from_be_bytes),
                (_, false) => word.try_into().map(u32::from_le_bytes).map(u64::from),
                (_, true) => word.try_into().map(u32::from_be_bytes).map(u64::from),
            };
            if let Ok(value) = value {
                candidate(value);
            }
        }
    }
    found.into_iter().collect()
}

/// Half-open address ranges, joined where they overlap or touch.
///
/// Every function explored adds its runs, and they are asked of only when
/// all that is called has been explored. Joined in as each came, they cost
/// a search of the tree per run (a twelfth of what the recovering thread
/// did for a large binary, once its walks were taken ahead); kept loose
/// until the first question, they are sorted and joined in one pass.
#[derive(Default)]
struct Runs {
    /// Start -> end.
    joined: BTreeMap<u64, u64>,
    /// Ranges not yet joined in.
    loose: Vec<(u64, u64)>,
}

impl Runs {
    fn insert(&mut self, start: u64, end: u64) {
        if start < end {
            self.loose.push((start, end));
        }
    }

    /// Join in the ranges added since the last question: one at a time
    /// when they are few beside those joined, so that a question after
    /// every few costs no pass over all of them; else all in one pass.
    fn settle(&mut self) {
        if self.loose.len() < self.joined.len() / 8 {
            for (start, end) in std::mem::take(&mut self.loose) {
                self.join(start, end);
            }
            return;
        }
        if self.loose.is_empty() {
            return;
        }
        let mut all = std::mem::take(&mut self.loose);
        all.extend(std::mem::take(&mut self.joined));
        all.sort_unstable();
        let mut joined: Vec<(u64, u64)> = Vec::new();
        for (start, end) in all {
            match joined.last_mut() {
                Some(last) if last.1 >= start => last.1 = last.1.max(end),
                _ => joined.push((start, end)),
            }
        }
        self.joined = joined.into_iter().collect();
    }

    fn join(&mut self, mut start: u64, mut end: u64) {
        if let Some((&before, &reach)) = self.joined.range(..=start).next_back()
            && reach >= start
        {
            start = before;
            end = end.max(reach);
        }
        while let Some((&inner, &reach)) = self.joined.range(start..=end).next() {
            self.joined.remove(&inner);
            end = end.max(reach);
        }
        self.joined.insert(start, end);
    }

    /// Whether `addr` is in a range, of those [settled](Self::settle).
    fn contains(&self, addr: u64) -> bool {
        self.joined
            .range(..=addr)
            .next_back()
            .is_some_and(|(_, &end)| addr < end)
    }

    /// Bytes in the union of the ranges [settled](Self::settle).
    fn bytes(&self) -> u64 {
        self.joined
            .iter()
            .map(|(&start, &end)| end.saturating_sub(start))
            .fold(0, u64::saturating_add)
    }
}

/// The addresses explored code jumps or branches to, or through.
///
/// They are asked of only when all that is called has been explored, of
/// the few addresses code takes; a table of every one of them, added to as
/// each function was explored, was a seventh of what the recovering thread
/// did for a large binary once its walks were taken ahead, nearly every
/// address a miss of the cache. So they are gathered at the first question,
/// from the references of the functions explored by then, into pages of 512
/// addresses a bit each: a function's targets lie close together, and so
/// land on a page already at hand.
#[derive(Default)]
struct Reached {
    /// An address over 512 -> which of its page's addresses are reached.
    pages: Map<u64, [u64; 8]>,
    /// How many of the functions explored are gathered.
    gathered: usize,
}

impl Reached {
    /// Whether a jump or branch of one of `functions`, all those explored
    /// so far in the order they were explored in, goes to or through `addr`.
    fn contains(&mut self, functions: &[(Function, Detail)], addr: u64) -> bool {
        for (function, _) in functions.get(self.gathered..).unwrap_or_default() {
            for r in function.refs.iter().filter(|r| r.kind != RefKind::Call) {
                let to = r.addr();
                let page = self.pages.entry(to >> 9).or_insert([0; 8]);
                if let Some(word) = page.get_mut((to >> 6 & 7) as usize) {
                    *word |= 1 << (to & 63);
                }
            }
        }
        self.gathered = functions.len();
        self.pages
            .get(&(addr >> 9))
            .and_then(|page| page.get((addr >> 6 & 7) as usize))
            .is_some_and(|word| word >> (addr & 63) & 1 != 0)
    }
}

/// What recovery is told of an image before it reads any of its code, the
/// same for every walk: shared, so that a walk taken ahead of its turn (see
/// [`ahead`]) reads what the recovery itself does.
struct Facts<'a> {
    memory: Memory<'a>,
    table_entries: usize,
    /// Import slots, and the import of each.
    imports: Map<u64, Option<usize>>,
    /// Slots the loader fills with an address, and the address.
    rebased: Map<u64, u64>,
    /// Slots and functions whose callers never resume.
    noreturn: Set<u64>,
    /// Function start -> its landing pads.
    handlers: Map<u64, Vec<u64>>,
    /// C runtime start routines (functions and import slots) -> which
    /// argument is `main`.
    starts: Map<u64, usize>,
    /// Function start -> the end of the code unwind tables say it spans.
    extents: Map<u64, u64>,
    /// Function start -> its end, for the functions the caller states.
    stated: BTreeMap<u64, u64>,
}

/// The function starts a walk asks of, and how each was found.
enum Entries {
    /// The recovery's own, which it adds to and takes from as it goes.
    Own(BTreeMap<u64, Found>),
    /// The starts as they stood when the sweep ended, in address order:
    /// what a walk taken ahead of its turn asks of, and cannot change.
    Past(Arc<[(u64, Found)]>),
}

impl Entries {
    /// How the start at `addr` was found, when it is one.
    fn get(&self, addr: u64) -> Option<Found> {
        match self {
            Self::Own(entries) => entries.get(&addr).copied(),
            Self::Past(entries) => {
                let at = entries.binary_search_by_key(&addr, |&(start, _)| start);
                Some(entries.get(at.ok()?)?.1)
            }
        }
    }

    fn contains(&self, addr: u64) -> bool {
        match self {
            Self::Own(entries) => entries.contains_key(&addr),
            Self::Past(entries) => entries
                .binary_search_by_key(&addr, |&(start, _)| start)
                .is_ok(),
        }
    }

    /// The first start at or past `addr`.
    fn at_or_past(&self, addr: u64) -> Option<u64> {
        match self {
            Self::Own(entries) => entries.range(addr..).next().map(|(&start, _)| start),
            Self::Past(entries) => {
                let at = entries.partition_point(|&(start, _)| start < addr);
                entries.get(at).map(|&(start, _)| start)
            }
        }
    }

    /// Whether a start lies from `low` to `high`, both included.
    fn within(&self, low: u64, high: u64) -> bool {
        self.at_or_past(low).is_some_and(|start| start <= high)
    }

    fn len(&self) -> usize {
        match self {
            Self::Own(entries) => entries.len(),
            Self::Past(entries) => entries.len(),
        }
    }

    /// Every start, in address order.
    fn starts(&self) -> Vec<u64> {
        match self {
            Self::Own(entries) => entries.keys().copied().collect(),
            Self::Past(entries) => entries.iter().map(|&(start, _)| start).collect(),
        }
    }

    /// Every start and how it was found, in address order.
    fn all(&self) -> Vec<(u64, Found)> {
        match self {
            Self::Own(entries) => entries
                .iter()
                .map(|(&start, &found)| (start, found))
                .collect(),
            Self::Past(entries) => entries.to_vec(),
        }
    }
}

struct Work<'a> {
    facts: Arc<Facts<'a>>,
    decoder: Decoder<'a>,
    /// Instructions left to decode.
    budget: usize,
    /// References left to keep.
    refs: usize,
    truncated: bool,
    /// Function starts known so far, and how each was found.
    entries: Entries,
    /// Whether a call to each function may return, as far as a walk of it
    /// found.
    returns: Map<u64, bool>,
    /// Instructions left for those walks.
    return_budget: usize,
    /// Address -> the import slot the code there only jumps through.
    thunks: Map<u64, Option<u64>>,
    /// The literal-pool words the sweep stepped over: data, where no
    /// function an address or call names starts.
    pools: Set<u64>,
    /// Entries explored so far.
    explored: Set<u64>,
    /// The key of each walk's own tables: drawn once, not once a function.
    keyed: Keyed,
    /// Where the code a walk last asked for lies: its next instruction is
    /// nearly always there too.
    near: Near<'a>,
    /// The instructions [`Self::never_returns`] read past a call, by
    /// address, when the decoder keeps nothing between instructions: the
    /// walk that goes on past the call takes them from here. Decoded twice,
    /// they were a tenth of the instructions a large binary's walks decode.
    ahead: [Option<(u64, Insn)>; 2],
    /// The starts added or dropped since functions were offered for
    /// exploring ahead, when they were: a walk taken ahead holds only if
    /// none of these is among the addresses it asked of.
    changed: Option<BTreeSet<u64>>,
    /// What the walk under way asked that its turn may answer otherwise,
    /// when it is taken ahead of its turn.
    asked: Option<Asked>,
}

/// What a walk taken ahead of its turn asked of the starts beyond the code
/// it decoded and the targets it refers to, and whether it came to a
/// question only its turn can answer.
#[derive(Default)]
struct Asked {
    /// Address ranges, both ends included, in which it asked for a start.
    ranges: Vec<(u64, u64)>,
    /// It needed what other walks leave behind: which starts are explored,
    /// or whether a function returns (found by walks that share a budget).
    strayed: bool,
}

/// A function explored ahead of its turn, from the starts as the sweep left
/// them, and what tells whether its turn would explore it the same way.
struct Early {
    explored: Explored,
    /// Instructions it cost, and references.
    budget: usize,
    refs: usize,
    /// The addresses, first to last, that hold the code it decoded, its
    /// landing pads and wherever else it asked for a start.
    hull: (u64, u64),
    /// The targets of its jumps and branches outside those, in order.
    outside: Vec<u64>,
}

/// One function's walk under way.
struct Walk {
    entry: u64,
    /// Every instruction decoded, by address.
    insns: Insns,
    /// Block starts.
    leaders: BTreeSet<u64>,
    /// Block starts still to walk, with the register values on the path
    /// that found them.
    pending: Vec<(u64, Tracker)>,
    /// Register values `pending` holds, at most [`PENDING_VALUES`].
    values: usize,
    refs: Vec<Ref>,
    /// The code addresses the first `gathered` of `refs` reach, to ask of
    /// in constant time. Only a function that takes in a part with its own
    /// unwind entry asks, so they are gathered when it does: kept as each
    /// reference was made, they cost every function a table.
    referenced: Set<u64>,
    gathered: usize,
    calls: Vec<u64>,
    mains: Vec<u64>,
    pointers: Vec<u64>,
    tails: Vec<u64>,
    /// Calls that never return.
    ends: Set<u64>,
    /// Indirect jump -> how many targets its table gave.
    cases: Map<u64, u32>,
    /// Whether the function is the program's entry point.
    start: bool,
    invalid: u64,
    unresolved: u64,
}

impl Walk {
    fn new(entry: u64, start: bool, keyed: Keyed) -> Self {
        Self {
            entry,
            insns: Insns::default(),
            leaders: BTreeSet::from([entry]),
            pending: Vec::new(),
            values: 0,
            refs: Vec::new(),
            referenced: Set::with_hasher(keyed),
            gathered: 0,
            calls: Vec::new(),
            mains: Vec::new(),
            pointers: Vec::new(),
            tails: Vec::new(),
            ends: Set::with_hasher(keyed),
            cases: Map::with_hasher(keyed),
            start,
            invalid: 0,
            unresolved: 0,
        }
    }

    fn refer(&mut self, from: u64, to: Dest, kind: RefKind) {
        self.refs.push(Ref::new(from, to, kind));
    }

    /// Whether a reference made so far reaches the code at `addr`.
    fn refers_to(&mut self, addr: u64) -> bool {
        let fresh = self.refs.get(self.gathered..).unwrap_or_default();
        self.referenced
            .extend(fresh.iter().filter_map(|r| match r.to {
                Dest::Code(to) => Some(to),
                Dest::Slot { .. } => None,
            }));
        self.gathered = self.refs.len();
        self.referenced.contains(&addr)
    }
}

/// What a function's graph and extent need of an instruction it decoded,
/// kept per address instead of the whole [`Insn`], which is twelve times
/// the size: maps of these are smaller and quicker to search and grow.
#[derive(Clone, Copy)]
struct Decoded {
    len: u32,
    exit: Exit,
    /// A conditional return or jump: it also runs on.
    falls: bool,
}

/// How an instruction leaves its block, if it does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Exit {
    /// On to the next instruction: any but a transfer, and calls.
    Next,
    Jump,
    Branch,
    /// Through a table or a register: to its cases.
    Indirect,
    /// Out of the function: a return, a trap, a jump through a slot or to
    /// an unknown place.
    Leaves,
    Invalid,
}

impl From<&Insn> for Decoded {
    fn from(insn: &Insn) -> Self {
        let exit = match insn.flow {
            Flow::Next
            | Flow::Call(_)
            | Flow::CallSlot(_)
            | Flow::CallIndirect
            | Flow::CallRegister(_) => Exit::Next,
            Flow::Jump(_) => Exit::Jump,
            Flow::Branch(_) => Exit::Branch,
            Flow::JumpMemory(_)
            | Flow::JumpRegister(_)
            | Flow::JumpAdd { .. }
            | Flow::JumpTable { .. } => Exit::Indirect,
            Flow::JumpSlot(_) | Flow::JumpIndirect | Flow::Return | Flow::Stop => Exit::Leaves,
            Flow::Invalid => Exit::Invalid,
        };
        Self {
            len: insn.len,
            exit,
            falls: insn.falls,
        }
    }
}

/// The instructions one function's walk decoded, by address. A walk decodes
/// each instruction where the last ended, so they are kept a page of 64
/// addresses at a time, each in the place its address gives it: while the
/// walk stays on a page, an instruction is asked for and kept without a
/// search. A page takes the room its span of one-byte instructions would in
/// a map by address, so no input makes these take more than that map could.
#[derive(Default)]
struct Insns {
    /// Page number, an address over 64, -> where the page is in `pages`.
    /// Every page holds an instruction.
    index: BTreeMap<u64, usize>,
    pages: Vec<Page>,
    /// The page an instruction was last kept on, and where it is.
    last: Option<(u64, usize)>,
}

/// The instructions at 64 addresses in a row.
struct Page {
    /// Bit `n` is set when an instruction is at place `n`.
    held: u64,
    insns: [Decoded; 64],
}

impl Page {
    /// The instructions at places `held` has a bit for, with the address of
    /// each on the page that starts at `base`, lowest first.
    fn iter(&self, base: u64, mut held: u64) -> impl Iterator<Item = (u64, Decoded)> + '_ {
        std::iter::from_fn(move || {
            let place = held.trailing_zeros();
            // Clears the lowest bit set.
            held &= held.checked_sub(1)?;
            let insn = self.insns.get(usize::try_from(place).ok()?)?;
            Some((base | u64::from(place), *insn))
        })
    }
}

impl Insns {
    /// Where page `number` is in `pages`, if any instruction is on it.
    fn page(&self, number: u64) -> Option<&Page> {
        let at = match self.last {
            Some((last, at)) if last == number => at,
            _ => *self.index.get(&number)?,
        };
        self.pages.get(at)
    }

    /// Whether an instruction was kept at `addr`.
    fn contains(&self, addr: u64) -> bool {
        self.page(addr >> 6)
            .is_some_and(|page| page.held & (1 << (addr & 63)) != 0)
    }

    /// Keep `insn` as the instruction at `addr`.
    fn insert(&mut self, addr: u64, insn: Decoded) {
        let number = addr >> 6;
        let at = match self.last {
            Some((last, at)) if last == number => at,
            _ => *self.index.entry(number).or_insert_with(|| {
                // `held` says which places count: the rest hold anything.
                self.pages.push(Page {
                    held: 0,
                    insns: [insn; 64],
                });
                self.pages.len().saturating_sub(1)
            }),
        };
        self.last = Some((number, at));
        let Some(page) = self.pages.get_mut(at) else {
            return;
        };
        page.held |= 1 << (addr & 63);
        if let Some(slot) = page.insns.get_mut(usize::try_from(addr & 63).unwrap_or(0)) {
            *slot = insn;
        }
    }

    /// Every instruction and its address, in address order.
    fn iter(&self) -> impl Iterator<Item = (u64, Decoded)> + '_ {
        self.index
            .iter()
            .filter_map(|(&number, &at)| Some((number, self.pages.get(at)?)))
            .flat_map(|(number, page)| page.iter(number << 6, page.held))
    }

    /// The last instruction at or before `addr`, and its address.
    fn at_or_before(&self, addr: u64) -> Option<(u64, Decoded)> {
        let number = addr >> 6;
        self.index.range(..=number).rev().find_map(|(&page, &at)| {
            // On the page of `addr`, only the places up to its own.
            let places = if page == number {
                u64::MAX >> (!addr & 63)
            } else {
                u64::MAX
            };
            let page_at = self.pages.get(at)?;
            page_at.iter(page << 6, page_at.held & places).last()
        })
    }
}

/// One explored function, and what it found beyond itself.
struct Explored {
    function: Function,
    detail: Detail,
    /// Direct call targets.
    calls: Vec<u64>,
    /// What it passes a C runtime start routine as `main`.
    mains: Vec<u64>,
    /// Code addresses it loads: functions whose address is taken.
    pointers: Vec<u64>,
    /// Fixed addresses it jumps to through a register: tail calls.
    tails: Vec<u64>,
    /// Address ranges of its instructions.
    runs: Vec<(u64, u64)>,
    /// Instructions on its paths that do not decode.
    invalid: u64,
    /// Indirect jumps it makes to targets not known.
    unresolved: u64,
}

impl<'a> Work<'a> {
    /// What walks the code `facts` describe, asking `entries` for the
    /// function starts, within `budget` instructions and `refs` references.
    fn new(
        facts: Arc<Facts<'a>>,
        decoder: Decoder<'a>,
        budget: usize,
        refs: usize,
        entries: Entries,
    ) -> Self {
        Self {
            facts,
            decoder,
            budget,
            refs,
            truncated: false,
            entries,
            returns: Map::default(),
            return_budget: 0,
            thunks: Map::default(),
            pools: Set::default(),
            explored: Set::default(),
            keyed: Keyed::default(),
            near: Near::default(),
            ahead: [None; 2],
            changed: None,
            asked: None,
        }
    }

    /// Explore the function at `entry` ahead of its turn, with `budget`
    /// instructions and `refs` references to spend: all its turn could
    /// have. `None` when the walk came to a question only its turn can
    /// answer, or ran out of either.
    fn explore_early(&mut self, entry: u64, budget: usize, refs: usize) -> Option<Early> {
        (self.budget, self.refs, self.truncated) = (budget, refs, false);
        self.asked = Some(Asked::default());
        let explored = self.explore(entry);
        let asked = self.asked.take()?;
        if asked.strayed || self.truncated {
            return None;
        }
        let mut hull = (entry, entry);
        let pads = self.facts.handlers.get(&entry).into_iter().flatten();
        let pads = pads.map(|&pad| (pad, pad));
        // A run's end is asked of too: the walk stops at a start there.
        for (low, high) in explored
            .runs
            .iter()
            .copied()
            .chain(pads)
            .chain(asked.ranges)
        {
            hull = (hull.0.min(low), hull.1.max(high));
        }
        let mut outside: Vec<u64> = explored
            .function
            .refs
            .iter()
            .filter(|r| r.kind != RefKind::Call)
            .filter_map(|r| match r.to {
                Dest::Code(to) => Some(to),
                Dest::Slot { .. } => None,
            })
            .filter(|&to| to < hull.0 || hull.1 < to)
            .collect();
        outside.sort_unstable();
        outside.dedup();
        Some(Early {
            explored,
            budget: budget.saturating_sub(self.budget),
            refs: refs.saturating_sub(self.refs),
            hull,
            outside,
        })
    }

    /// Whether exploring its function now would find what `early` found
    /// ahead: there is the budget it took, and no start was added or
    /// dropped since at an address it asked of. Every other answer a walk
    /// is given is the same whenever it asks: a start that stays is found
    /// the same ways and more, and the walk only tells one found by unwind
    /// data alone from the rest, where it strays.
    fn holds(&self, early: &Early) -> bool {
        let Some(changed) = &self.changed else {
            return false;
        };
        let (low, high) = early.hull;
        self.budget >= early.budget
            && self.refs >= early.refs
            && (changed.is_empty()
                || (low <= high
                    && changed.range(low..=high).next().is_none()
                    && early.outside.iter().all(|to| !changed.contains(to))))
    }

    /// Take what `early` found exploring the function at `entry` ahead of
    /// its turn for what [`Self::explore`] would find now.
    fn adopt(&mut self, entry: u64, early: Early) -> Explored {
        self.explored.insert(entry);
        self.budget = self.budget.saturating_sub(early.budget);
        self.refs = self.refs.saturating_sub(early.refs);
        early.explored
    }

    /// Decode one instruction, or `None` when the budget is spent.
    fn decode(&mut self, bytes: &'a [u8], addr: u64) -> Option<Insn> {
        if self.budget == 0 {
            self.truncated = true;
            return None;
        }
        self.budget = self.budget.saturating_sub(1);
        let insn = self.decoder.decode(bytes, addr);
        Some(self.slot_targets(insn))
    }

    /// [`Self::decode`] the instruction at `addr`, where `bytes` are the
    /// code [`Memory::code`] gives there: one read ahead of the walk is
    /// taken as it was read, at the same cost to the budget.
    fn decode_at(&mut self, bytes: &'a [u8], addr: u64) -> Option<Insn> {
        let Some(&(_, insn)) = self.ahead.iter().flatten().find(|&&(at, _)| at == addr) else {
            return self.decode(bytes, addr);
        };
        if self.budget == 0 {
            self.truncated = true;
            return None;
        }
        self.budget = self.budget.saturating_sub(1);
        Some(self.slot_targets(insn))
    }

    /// `insn`, with a call or jump through a slot that holds a function of
    /// this binary made direct: a MIPS GOT slot holds its function's address
    /// until the loader relocates it.
    fn slot_targets(&self, mut insn: Insn) -> Insn {
        if self.decoder.slots_hold_targets() {
            let target = |slot: u64| {
                let to = self.facts.memory.read(slot, self.decoder.address_width())?;
                (!self.facts.imports.contains_key(&slot) && self.facts.memory.is_code(to))
                    .then_some(to)
            };
            insn.flow = match insn.flow {
                Flow::CallSlot(slot) => target(slot).map_or(insn.flow, Flow::Call),
                Flow::JumpSlot(slot) => target(slot).map_or(insn.flow, Flow::Jump),
                flow => flow,
            };
        }
        insn
    }

    /// Record a function start inside code, found `how`: the function's
    /// own entry, when `addr` is one past the start (64-bit ELFv2's local
    /// entry). The entry, when it is new.
    /// The stated function `addr` lies in: its start and its end.
    fn stated_at(&self, addr: u64) -> Option<(u64, u64)> {
        let (&start, &end) = self.facts.stated.range(..=addr).next_back()?;
        (addr < end).then_some((start, end))
    }

    /// The stated function from `entry` to `end`, read in a line: each of
    /// its instructions once, in address order, whatever path reaches it.
    /// Nothing is followed, so a jump table's cases are read as the code
    /// after the jump, and no register is tracked: an indirect jump is one
    /// whose targets are not known.
    ///
    /// `None` when the code is not one line of instructions: it runs into
    /// bytes that do not decode, or branches into the middle of an
    /// instruction read (bytes put behind a jump to mislead such a
    /// reading). Only following its paths reads that.
    fn read(&mut self, entry: u64, end: u64) -> Option<Explored> {
        self.decoder.reset();
        // Every instruction's address, and the ones the function branches
        // to.
        let (mut starts, mut targets) = (Vec::new(), Vec::new());
        let mut refs = Vec::new();
        let (mut calls, mut tails, mut pointers) = (Vec::new(), Vec::new(), Vec::new());
        let mut unresolved = 0_u64;
        // Block starts, and the address after each instruction that ends a
        // block, with the edges it leaves by and whether it leaves the
        // function.
        let mut leaders = vec![entry];
        let mut ends: Vec<(u64, u32, bool)> = Vec::new();
        // Whether the instruction before runs into this one.
        let mut open = true;
        let mut addr = entry;
        let mut high = entry;
        while addr < end {
            let Some(bytes) = self.facts.memory.code_near(&mut self.near, addr) else {
                break;
            };
            let Some(insn) = self.decode_at(bytes, addr) else {
                break;
            };
            let next = addr.wrapping_add(u64::from(insn.len));
            starts.push(addr);
            // A trap nothing runs into is padding.
            if !open && matches!(insn.flow, Flow::Stop | Flow::Invalid) {
                addr = next;
                continue;
            }
            // Code after a jump or a return: a table's case, or what another
            // function jumps to.
            if !open {
                leaders.push(addr);
            }
            high = next;
            if let Note::Address { addr: to, .. } = insn.note
                && self.decoder.notes_pointers()
                && to.is_multiple_of(self.decoder.alignment())
                && !(entry..end).contains(&to)
                && self.facts.memory.is_code(to)
            {
                pointers.push(to);
            }
            let falls = u32::from(insn.falls);
            let jump = |to: u64, targets: &mut Vec<u64>, tails: &mut Vec<u64>| {
                if (entry..end).contains(&to) {
                    targets.push(to);
                } else {
                    tails.push(to);
                }
            };
            open = insn.falls;
            match insn.flow {
                Flow::Next | Flow::CallIndirect | Flow::CallRegister(_) => open = true,
                Flow::Call(to) => {
                    refs.push(Ref::new(addr, Dest::Code(to), RefKind::Call));
                    calls.push(to);
                    open = true;
                }
                Flow::CallSlot(slot) => {
                    if let Some(to) = self.rebased_code(slot) {
                        refs.push(Ref::new(addr, Dest::Code(to), RefKind::Call));
                        calls.push(to);
                    } else {
                        refs.push(Ref::new(addr, self.slot(slot), RefKind::Call));
                    }
                    open = true;
                }
                Flow::Branch(to) => {
                    refs.push(Ref::new(addr, Dest::Code(to), RefKind::Branch));
                    jump(to, &mut targets, &mut tails);
                    leaders.push(next);
                    ends.push((next, 2, false));
                    open = true;
                }
                Flow::Jump(to) => {
                    refs.push(Ref::new(addr, Dest::Code(to), RefKind::Jump));
                    jump(to, &mut targets, &mut tails);
                    ends.push((next, falls.saturating_add(1), false));
                }
                Flow::JumpSlot(slot) => {
                    if let Some(to) = self.rebased_code(slot) {
                        refs.push(Ref::new(addr, Dest::Code(to), RefKind::Jump));
                        tails.push(to);
                    } else {
                        refs.push(Ref::new(addr, self.slot(slot), RefKind::Jump));
                    }
                    ends.push((next, falls, true));
                }
                Flow::JumpMemory(_)
                | Flow::JumpRegister(_)
                | Flow::JumpAdd { .. }
                | Flow::JumpTable { .. }
                | Flow::JumpIndirect => {
                    unresolved = unresolved.saturating_add(1);
                    ends.push((next, falls, true));
                }
                Flow::Invalid => return None,
                Flow::Return | Flow::Stop => ends.push((next, falls, true)),
            }
            if insn.falls {
                leaders.push(next);
            }
            addr = next;
        }
        if !targets.iter().all(|to| starts.binary_search(to).is_ok()) {
            return None;
        }
        self.explored.insert(entry);
        leaders.append(&mut targets);
        leaders.sort_unstable();
        leaders.dedup();
        leaders.retain(|&leader| leader < high);
        // A block runs to the instruction that ends it, or into the next.
        let (mut edges, mut exits) = (0_u32, 0_u32);
        let mut ending = ends.iter().copied().peekable();
        let mut starts = leaders.iter().copied().peekable();
        while let Some(leader) = starts.next() {
            while ending.next_if(|&(next, ..)| next <= leader).is_some() {}
            let following = starts.peek().copied();
            match ending.peek() {
                Some(&(next, out, exit)) if following.is_none_or(|start| next <= start) => {
                    edges = edges.saturating_add(out);
                    exits = exits.saturating_add(u32::from(exit));
                }
                _ if following.is_some() => edges = edges.saturating_add(1),
                _ => {}
            }
        }
        let blocks = u32::try_from(leaders.len()).unwrap_or(u32::MAX);
        let complexity = u64::from(edges)
            .saturating_add(2 * u64::from(exits))
            .saturating_sub(u64::from(blocks));
        self.truncated |= refs.len() > self.refs;
        self.refs = self.refs.saturating_sub(refs.len());
        refs.shrink_to_fit();
        Some(Explored {
            function: Function {
                entry,
                name: None,
                size: high.saturating_sub(entry),
                blocks,
                complexity: u32::try_from(complexity).unwrap_or(u32::MAX),
                refs,
            },
            detail: Detail {
                edges,
                thunk: None,
                found: Found::default(),
            },
            calls,
            mains: Vec::new(),
            pointers,
            tails,
            runs: vec![(entry, high)],
            invalid: 0,
            unresolved,
        })
    }

    fn add_entry(&mut self, addr: u64, how: Found, most: usize) -> Option<u64> {
        let addr = self.decoder.global_entry(addr, &self.facts.memory);
        let Entries::Own(entries) = &mut self.entries else {
            return None;
        };
        if let Some(found) = entries.get_mut(&addr) {
            *found |= how;
            return None;
        }
        // No function starts inside one that is stated.
        let inside = self.stated_at(addr).is_some_and(|(start, _)| start != addr);
        if inside || !self.facts.memory.is_code(addr) {
            return None;
        }
        let inferred = Found::CALL | Found::SWEEP | Found::TAIL_CALL | Found::POINTER;
        // Pools hold aligned words; Thumb code addresses carry bit 0.
        if inferred.contains(how) && self.pools.contains(&(addr & !3)) {
            return None;
        }
        // An address only taken, never called, is a function's when it is
        // as aligned as functions are.
        if how == Found::POINTER && !addr.is_multiple_of(self.decoder.function_alignment()) {
            return None;
        }
        if self.entries.len() >= most {
            self.truncated = true;
            return None;
        }
        if let Entries::Own(entries) = &mut self.entries {
            entries.insert(addr, how);
        }
        if let Some(changed) = &mut self.changed {
            changed.insert(addr);
        }
        Some(addr)
    }

    /// Record the literal-pool words a segment's `l32r`s read, so the
    /// sweep steps over them as data. A linear decode finds them; where it
    /// strays into a pool it resyncs within a few instructions, and a word
    /// another `l32r` names is skipped so the stray is brief.
    fn collect_literals(&mut self, base: u64, bytes: &'a [u8]) {
        self.decoder.reset();
        let mut offset = 0_usize;
        while let Some(rest) = bytes.get(offset..).filter(|rest| !rest.is_empty()) {
            let addr = base.wrapping_add(offset as u64);
            if addr.is_multiple_of(4) && self.pools.contains(&addr) {
                offset = offset.saturating_add(4);
                self.decoder.reset();
                continue;
            }
            if let Some(pool) = self.decoder.literal(rest, addr) {
                self.pools.insert(pool);
            }
            let len = self.decoder.decode(rest, addr).len.max(1);
            offset = offset.saturating_add(usize::try_from(len).unwrap_or(1));
        }
        self.decoder.reset();
    }

    /// Linear sweep of every code segment for direct calls into code,
    /// direct jumps to code that starts a frame, and code only a function
    /// starts with (64-bit ELFv2's global entry). (Code after `int3` padding
    /// is no sign of a function: MSVC aligns jump targets inside functions
    /// with it.) Windows of bytes as random as compressed or encrypted data
    /// (a packer's payload kept in `.text`) are skipped: what decodes there
    /// is noise, and its calls go nowhere real.
    fn sweep(&mut self, most: usize, mut ahead: Option<&mut Lead<'_, 'a>>) {
        // Each byte once, however many segments claim it.
        let segments: Vec<(u64, &[u8])> = self
            .facts
            .memory
            .spans()
            .filter(|span| span.executable)
            .map(|span| (span.addr, span.bytes))
            .collect();
        if self.decoder.literals_behind() {
            for &(base, bytes) in &segments {
                self.collect_literals(base, bytes);
            }
        }
        for (base, bytes) in segments {
            if !self.sweep_segment(base, bytes, most, ahead.as_deref_mut()) {
                break;
            }
        }
        // A piece not yet swept is of no use now.
        if let Some(lead) = ahead {
            lead.swept();
        }
    }

    /// Sweep the code segment at `base`, taking what pieces of it `ahead`
    /// holds; false when the budget ran out.
    fn sweep_segment(
        &mut self,
        base: u64,
        bytes: &'a [u8],
        most: usize,
        mut ahead: Option<&mut Lead<'_, 'a>>,
    ) -> bool {
        let step = usize::try_from(self.decoder.alignment()).unwrap_or(1);
        let mode = self.decoder.sweep_mode();
        // Pools found in a pass before this one (sets whose literals sit
        // behind the code that reads them), or else as the sweep meets the
        // code ahead of them.
        let behind = self.decoder.literals_behind();
        self.decoder.reset();
        let mut offset = 0_usize;
        let mut window = usize::MAX;
        // Literal-pool words ahead, which hold data.
        let mut pools: BTreeSet<u64> = BTreeSet::new();
        // Whether only padding and pools have followed a pool or the end of
        // a block: the code after that starts a function when it sets up a
        // frame (one nothing calls, in a static binary). Only on sets with
        // pools, whose frames are distinctive.
        let mut after_end = false;
        // The piece swept ahead that the sweep is in, until it joins it, and
        // how many pieces it has asked for.
        let (mut piece, mut asked) = (None, 0_usize);
        while let Some(rest) = bytes.get(offset..).filter(|rest| !rest.is_empty()) {
            if let Some(ahead) = ahead.as_deref_mut()
                && offset / ahead::PIECE >= asked
            {
                asked = (offset / ahead::PIECE).saturating_add(1);
                piece = ahead.take(base, bytes, offset);
            }
            // Where a piece's decoder was clean and this one is, the two
            // decode alike from here on: take what the piece found.
            if let Some(decoded) = piece.as_ref().and_then(|held| held.decoded_from(offset))
                && self.decoder.clean()
                && self.budget >= decoded
                && let Some(swept) = piece.take()
            {
                self.budget = self.budget.saturating_sub(decoded);
                for &(start, how) in swept.seeds_from(offset) {
                    self.add_entry(start, how, most);
                }
                (offset, window, self.decoder) = (swept.end, swept.window, swept.decoder);
                continue;
            }
            if let Some(end) = past_random(bytes, offset, &mut window) {
                offset = end;
                self.decoder.reset();
                continue;
            }
            // A stated function is read in its turn, calls and all.
            if let Some((_, end)) = self.stated_at(base.wrapping_add(offset as u64)) {
                offset = usize::try_from(end.wrapping_sub(base)).unwrap_or(usize::MAX);
                self.decoder.reset();
                continue;
            }
            let addr = base.wrapping_add(offset as u64) | mode;
            // A literal-pool word: skip it as data, the way code after it
            // would.
            if behind && addr.is_multiple_of(4) && self.pools.contains(&addr) {
                offset = offset.saturating_add(4);
                self.decoder.reset();
                after_end = true;
                continue;
            }
            while pools
                .first()
                .is_some_and(|&pool| pool.saturating_add(4) <= addr)
            {
                pools.pop_first();
            }
            if let Some(&pool) = pools.first().filter(|&&pool| pool <= addr) {
                self.pools.insert(pool);
                offset = offset.saturating_add(step);
                self.decoder.reset();
                after_end = true;
                continue;
            }
            if !behind && let Some(pool) = self.decoder.literal(rest, addr) {
                pools.insert(pool);
            }
            let Some(insn) = self.decode(rest, addr) else {
                return false;
            };
            let seeds = sweep_seeds(
                &self.decoder,
                &self.facts.memory,
                rest,
                addr,
                &insn,
                after_end,
            );
            for (start, how) in seeds.into_iter().flatten() {
                self.add_entry(start, how, most);
            }
            after_end = (after_end && insn.pad)
                || (!pools.is_empty() || !self.pools.is_empty())
                    && matches!(
                        insn.flow,
                        Flow::Return | Flow::Jump(_) | Flow::JumpRegister(_) | Flow::Stop
                    )
                    && !insn.falls;
            let len = usize::try_from(insn.len).unwrap_or(usize::MAX).max(step);
            offset = offset.saturating_add(len);
        }
        true
    }

    /// The import slot the code at `addr` does nothing but jump through.
    fn thunk(&mut self, addr: u64) -> Option<u64> {
        if let Some(&known) = self.thunks.get(&addr) {
            return known;
        }
        // A copy decodes it, so the state of a walk under way stays as it
        // is. A stub's few instructions, decoded once, come out of no budget.
        let mut decoder = self.decoder.clone();
        decoder.reset();
        let mut found = None;
        let mut at = addr;
        for _ in 0..STUB_INSNS {
            let Some(bytes) = self.facts.memory.code(at) else {
                break;
            };
            let insn = self.slot_targets(decoder.decode(bytes, at));
            match insn.flow {
                Flow::JumpSlot(slot) => {
                    found = self.facts.imports.contains_key(&slot).then_some(slot);
                    break;
                }
                Flow::Next if insn.pad || decoder.stub_arithmetic() => {
                    at = at.wrapping_add(u64::from(insn.len));
                }
                _ => break,
            }
        }
        self.thunks.insert(addr, found);
        found
    }

    /// The `main` a call to `target` (a function or an import slot) at the
    /// end of the instruction before `next` passes, when `target` is a C
    /// runtime start routine: one named so, or, unnamed, the routine the
    /// program's entry point calls just before a trap (`call
    /// __libc_start_main; hlt`), when `main` travels in a register. `start`
    /// says whether the caller is that entry point.
    fn main(&mut self, start: bool, target: u64, next: u64, tracker: &Tracker) -> Option<u64> {
        let named = match self.facts.starts.get(&target) {
            Some(&argument) => Some(argument),
            None if self.facts.starts.is_empty() => None,
            None => self
                .thunk(target)
                .and_then(|slot| self.facts.starts.get(&slot).copied()),
        };
        let argument = match named {
            Some(argument) => argument,
            None => {
                if !start || self.decoder.argument(0).is_none() {
                    return None;
                }
                // A copy decodes it: the walk decodes it again.
                let bytes = self.facts.memory.code(next)?;
                if self.decoder.clone().decode(bytes, next).flow != Flow::Stop {
                    return None;
                }
                0
            }
        };
        let main = match self.decoder.argument(argument) {
            Some(reg) => tracker.held(reg),
            // On the stack: the last push is the first argument.
            None if argument == 0 => tracker.pushed(),
            None => None,
        }?;
        self.facts.memory.is_code(main).then_some(main)
    }

    /// Whether a call to `target`, which would resume at `next`, never
    /// returns: by name, or, when what follows the call soon fails to
    /// decode (the data word after musl's call to `_start_c`, past the TOC
    /// restore a 64-bit PowerPC call leaves), by a walk of the callee.
    /// Nothing else marks a call as final: the callers of a stripped wrapper
    /// of `abort` run on into what follows the call.
    fn never_returns(&mut self, target: u64, next: u64) -> bool {
        if self.named_noreturn(target) {
            return true;
        }
        // The delay slot, then two instructions. A decoder that keeps
        // nothing between instructions reads them itself, and the walk
        // takes them as read when it goes on past the call; any other
        // reads them in a copy, so that the walk's own stays as it is.
        let stateless = self.decoder.stateless();
        let mut copy = (!stateless).then(|| self.decoder.clone());
        self.ahead = [None; 2];
        let mut at = next;
        let mut nothing = false;
        for i in 0..2_u8.saturating_add(u8::from(self.decoder.delay_slots())) {
            let Some(bytes) = self.facts.memory.code_near(&mut self.near, at) else {
                nothing = true;
                break;
            };
            let insn = match copy.as_mut() {
                Some(copy) => copy.decode(bytes, at),
                None => {
                    let insn = self.decoder.decode(bytes, at);
                    if let Some(kept) = self.ahead.get_mut(usize::from(i)) {
                        *kept = Some((at, insn));
                    }
                    insn
                }
            };
            if insn.flow == Flow::Invalid {
                nothing = true;
                break;
            }
            if insn.flow != Flow::Next && !(i == 0 && self.decoder.delay_slots()) {
                break;
            }
            at = at.wrapping_add(u64::from(insn.len));
        }
        if !nothing {
            return false;
        }
        // The walks that tell share a budget and what each found: what one
        // finds depends on those before it.
        if let Some(asked) = &mut self.asked {
            asked.strayed = true;
            return false;
        }
        !self.may_return(target, RETURN_DEPTH)
    }

    /// Whether `target` is a function, or a stub of an import, known by
    /// name never to return.
    fn named_noreturn(&mut self, target: u64) -> bool {
        self.facts.noreturn.contains(&target)
            || self
                .thunk(target)
                .is_some_and(|slot| self.facts.noreturn.contains(&slot))
    }

    /// Whether a call to `target` may return: false only when no path
    /// through the code it reaches does, as in a stripped binary's `exit`,
    /// `abort` and `_start_c` (each path ends in a trap, a loop, or a call
    /// that never returns). Anything not followed (an indirect jump, an
    /// instruction that does not decode, a long walk) may return. A call
    /// chain back into a function still being walked counts as returning.
    fn may_return(&mut self, target: u64, depth: u8) -> bool {
        if let Some(&known) = self.returns.get(&target) {
            return known;
        }
        if depth == 0 || self.return_budget == 0 {
            return true;
        }
        self.returns.insert(target, true);
        let returns = self.walk_returns(target, depth);
        self.returns.insert(target, returns);
        returns
    }

    fn walk_returns(&mut self, target: u64, depth: u8) -> bool {
        let mut decoder = self.decoder.clone();
        let mut seen = Set::with_hasher(self.keyed);
        let mut pending = vec![target];
        while let Some(start) = pending.pop() {
            decoder.reset();
            let mut addr = start;
            while seen.insert(addr) {
                if seen.len() > RETURN_WALK || self.return_budget == 0 {
                    return true;
                }
                self.return_budget = self.return_budget.saturating_sub(1);
                let Some(bytes) = self.facts.memory.code(addr) else {
                    return true;
                };
                let insn = decoder.decode(bytes, addr);
                let callee_returns = |work: &mut Self, to: u64| {
                    !work.named_noreturn(to) && work.may_return(to, depth.saturating_sub(1))
                };
                let ends = match insn.flow {
                    Flow::Next | Flow::CallIndirect | Flow::CallRegister(_) => false,
                    Flow::Branch(to) => {
                        pending.push(to);
                        false
                    }
                    Flow::Call(to) => !callee_returns(self, to),
                    Flow::CallSlot(slot) => self.facts.noreturn.contains(&slot),
                    // A jump to another function's start: a tail call, which
                    // returns when that function does. Either way, this
                    // path goes no further.
                    Flow::Jump(to) if to != target && self.entries.contains(to) => {
                        if callee_returns(self, to) {
                            return true;
                        }
                        true
                    }
                    Flow::Jump(to) => {
                        pending.push(to);
                        true
                    }
                    Flow::JumpSlot(slot) if self.facts.noreturn.contains(&slot) => !insn.falls,
                    Flow::Stop => !insn.falls,
                    Flow::Return
                    | Flow::Invalid
                    | Flow::JumpSlot(_)
                    | Flow::JumpMemory(_)
                    | Flow::JumpRegister(_)
                    | Flow::JumpAdd { .. }
                    | Flow::JumpTable { .. }
                    | Flow::JumpIndirect => return true,
                };
                if ends {
                    break;
                }
                addr = addr.wrapping_add(u64::from(insn.len));
            }
        }
        false
    }

    fn explore(&mut self, entry: u64) -> Explored {
        self.explored.insert(entry);
        // No start is added or dropped while a function is explored: what
        // its own says of it holds for the whole walk.
        let start = self
            .entries
            .get(entry)
            .is_some_and(|found| found.contains(Found::ENTRY));
        let mut walk = Walk::new(entry, start, self.keyed);
        // Landing pads sit beneath the entry, so the body claims its own
        // code first; each starts a block nothing branches to.
        let fresh = Tracker::new(self.decoder.address_width());
        for &pad in self.facts.handlers.get(&entry).into_iter().flatten().rev() {
            if !self.entries.contains(pad)
                && self.facts.memory.is_code(pad)
                && walk.leaders.insert(pad)
            {
                walk.pending.push((pad, fresh.clone()));
            }
        }
        walk.pending.push((entry, fresh));
        let extent = self.facts.extents.get(&entry).copied();
        // How far into the extent the search for unreached code has come.
        let mut cursor = entry;
        loop {
            while let Some((start, tracker)) = walk.pending.pop() {
                walk.values = walk.values.saturating_sub(tracker.len());
                self.walk_block(&mut walk, start, tracker);
                // What a walk that strayed found is not kept.
                if self.asked.as_ref().is_some_and(|asked| asked.strayed) {
                    return self.finish(walk);
                }
            }
            // After a jump to targets not known, code the unwind table gives
            // this function that no path reached is reached from there: the
            // cases of a table without a bound (a switch on an enum the
            // compiler knows the range of).
            let Some(end) = extent.filter(|_| walk.unresolved > 0) else {
                break;
            };
            let Some(gap) = self.unreached(entry, end, &mut cursor, &walk.insns) else {
                break;
            };
            walk.leaders.insert(gap);
            walk.pending
                .push((gap, Tracker::new(self.decoder.address_width())));
        }
        self.finish(walk)
    }

    /// Walk the block at `start`, with the register values `tracker` holds
    /// on the path that found it, to its end: the block's own terminator,
    /// code walked before, or another function's start.
    fn walk_block(&mut self, walk: &mut Walk, start: u64, mut tracker: Tracker) {
        let mut addr = start;
        self.decoder.reset();
        // Whether the last instruction walked runs into `addr`, other than
        // by returning from a call (which may never return).
        let mut falls = false;
        // An address, and the first function start at or past it (the top
        // of the address space when none is). No start is added while a
        // function is explored, so none lies between them until the walk
        // leaves that span: one search per start passed, not one per
        // instruction.
        let ahead =
            |work: &Self, addr: u64| (addr, work.entries.at_or_past(addr).unwrap_or(u64::MAX));
        let (mut from, mut next_start) = ahead(self, addr);
        loop {
            if walk.insns.contains(addr) {
                return;
            }
            if addr < from || next_start < addr {
                (from, next_start) = ahead(self, addr);
            }
            if addr != walk.entry
                && next_start == addr
                && let Some(found) = self.entries.get(addr)
            {
                // Code that runs straight into a start known only from
                // unwind data continues there: a compiler that shrink-wraps
                // a function gives its parts their own unwind entries.
                // Anything else there is another function.
                if !(falls && found == Found::UNWIND) {
                    return;
                }
                // Whether the part is taken in depends on what was explored
                // before, and taking it in drops a start.
                if let Some(asked) = &mut self.asked {
                    asked.strayed = true;
                    return;
                }
                if self.explored.contains(&addr) {
                    return;
                }
                if let Entries::Own(entries) = &mut self.entries {
                    entries.remove(&addr);
                }
                if let Some(changed) = &mut self.changed {
                    changed.insert(addr);
                }
                if walk.refers_to(addr) {
                    walk.leaders.insert(addr);
                }
            }
            let Some(bytes) = self.facts.memory.code_near(&mut self.near, addr) else {
                return;
            };
            let Some(insn) = self.decode_at(bytes, addr) else {
                return;
            };
            walk.insns.insert(addr, Decoded::from(&insn));
            // Padding after a call that never returns runs into nothing.
            if !insn.pad {
                falls = insn.falls || matches!(insn.flow, Flow::Next | Flow::Branch(_));
            }
            if let Note::Address { addr: to, .. } = insn.note
                && self.decoder.notes_pointers()
                && to.is_multiple_of(self.decoder.alignment())
                && to != walk.entry
                && self.facts.memory.is_code(to)
            {
                walk.pointers.push(to);
            }
            self.track(&insn, &mut tracker);
            let next = addr.wrapping_add(u64::from(insn.len));
            if !self.step(walk, addr, next, &insn, &mut tracker) {
                return;
            }
            // A conditional return or jump ends its block; the code after
            // it, reached when the condition fails, starts one.
            if insn.falls {
                walk.leaders.insert(next);
            }
            addr = next;
        }
    }

    /// Carry what `insn` does to registers into `tracker`. Branches and
    /// calls only read registers; what a call changes, [`Self::step`]
    /// forgets. A compare-and-branch bounds a case value too, and a delay
    /// slot runs before a call or jump arrives.
    fn track(&self, insn: &Insn, tracker: &mut Tracker) {
        let delayed = self.decoder.delay_slots()
            && matches!(
                insn.flow,
                Flow::Call(_) | Flow::CallIndirect | Flow::CallSlot(_) | Flow::Jump(_)
            );
        if !(matches!(insn.flow, Flow::Next | Flow::Branch(_))
            || matches!(insn.note, Note::Value { .. })
            || delayed)
        {
            return;
        }
        let note = match insn.note {
            Note::Fetch {
                reg,
                mem,
                size,
                signed,
            } => self
                .fetched(tracker, mem, size, signed)
                .map_or(Note::Write(reg), |addr| Note::Address { reg, addr }),
            note => note,
        };
        tracker.note(note);
    }

    /// The address a load of `size` bytes from `mem` reads, when `mem` is
    /// a slot of this binary that holds one (written there, or by the
    /// loader).
    fn fetched(&self, tracker: &Tracker, mem: Mem, size: u8, signed: bool) -> Option<u64> {
        let slot = tracker
            .fixed(mem)
            .filter(|slot| !self.facts.imports.contains_key(slot))?;
        let value = match self.facts.memory.read(slot, size) {
            Some(0) | None => self.facts.rebased.get(&slot).copied(),
            value => value,
        }?;
        Some(if signed {
            table::sign_extend(value, size)
        } else {
            value
        })
    }

    /// Follow `insn`, at `addr`, out of its block: record what it calls,
    /// branches and jumps to, and queue its targets in this function.
    /// Whether the walk goes on to `next`.
    fn step(
        &mut self,
        walk: &mut Walk,
        addr: u64,
        next: u64,
        insn: &Insn,
        tracker: &mut Tracker,
    ) -> bool {
        // A register holding a fixed address of code: a call there.
        let flow = match insn.flow {
            Flow::CallRegister(reg) => tracker
                .held(reg)
                .filter(|&to| self.facts.memory.is_code(to))
                .map_or(Flow::CallIndirect, Flow::Call),
            flow => flow,
        };
        // A jump through a register holding a fixed address of code: a tail
        // call, as code of this function would be reached by a direct
        // branch (musl's PowerPC start code computes the next stage's
        // address from the PC; s390x `larl %r1, f; br %r1`).
        if let Flow::JumpRegister(reg) = flow
            && let Some(to) = tracker
                .held(reg)
                .filter(|&to| to != walk.entry && self.facts.memory.is_code(to))
        {
            walk.refer(addr, Dest::Code(to), RefKind::Jump);
            walk.tails.push(to);
            return insn.falls;
        }
        match flow {
            Flow::Next => {}
            Flow::CallIndirect | Flow::CallRegister(_) => {
                tracker.call(self.decoder.call_preserved());
            }
            Flow::Call(to) => {
                walk.mains.extend(self.main(walk.start, to, next, tracker));
                tracker.call(self.decoder.call_preserved());
                // A PC thunk returns the address after the call.
                let thunk = self
                    .facts
                    .memory
                    .code(to)
                    .and_then(|code| self.decoder.pc_thunk(code, addr, next));
                if let Some(note) = thunk {
                    tracker.note(note);
                }
                walk.refer(addr, Dest::Code(to), RefKind::Call);
                walk.calls.push(to);
                if self.never_returns(to, next) {
                    walk.ends.insert(addr);
                    return false;
                }
            }
            Flow::CallSlot(slot) => {
                walk.mains
                    .extend(self.main(walk.start, slot, next, tracker));
                tracker.call(self.decoder.call_preserved());
                if let Some(to) = self.rebased_code(slot) {
                    walk.refer(addr, Dest::Code(to), RefKind::Call);
                    walk.calls.push(to);
                    if self.never_returns(to, next) {
                        walk.ends.insert(addr);
                        return false;
                    }
                } else {
                    walk.refer(addr, self.slot(slot), RefKind::Call);
                    if self.facts.noreturn.contains(&slot) {
                        walk.ends.insert(addr);
                        return false;
                    }
                }
            }
            Flow::Branch(to) => {
                walk.refer(addr, Dest::Code(to), RefKind::Branch);
                self.reach(walk, to, tracker);
                // The fall-through starts a block; this walk decodes it.
                walk.leaders.insert(next);
            }
            Flow::Jump(to) => {
                walk.refer(addr, Dest::Code(to), RefKind::Jump);
                self.reach(walk, to, tracker);
                return false;
            }
            Flow::JumpSlot(slot) => {
                if let Some(to) = self.rebased_code(slot) {
                    walk.refer(addr, Dest::Code(to), RefKind::Jump);
                    walk.tails.push(to);
                } else {
                    walk.refer(addr, self.slot(slot), RefKind::Jump);
                }
                return insn.falls;
            }
            Flow::JumpMemory(_)
            | Flow::JumpRegister(_)
            | Flow::JumpAdd { .. }
            | Flow::JumpTable { .. } => {
                let mut targets = self.table_targets(addr, flow, tracker);
                // Each case is a reference and a block to queue: charged as
                // an instruction, so a table read by one jump costs what
                // its cases would.
                let room = self.budget.min(self.refs);
                if targets.len() > room {
                    targets.truncate(room);
                    self.truncated = true;
                }
                self.budget = self.budget.saturating_sub(targets.len());
                self.refs = self.refs.saturating_sub(targets.len());
                walk.cases
                    .insert(addr, u32::try_from(targets.len()).unwrap_or(u32::MAX));
                if targets.is_empty() {
                    walk.unresolved = walk.unresolved.saturating_add(1);
                }
                for to in targets {
                    walk.refer(addr, Dest::Code(to), RefKind::Case);
                    self.reach(walk, to, tracker);
                }
                return insn.falls;
            }
            Flow::JumpIndirect => {
                walk.unresolved = walk.unresolved.saturating_add(1);
                return insn.falls;
            }
            Flow::Invalid => {
                walk.invalid = walk.invalid.saturating_add(1);
                return false;
            }
            Flow::Return | Flow::Stop => return insn.falls,
        }
        true
    }

    /// Where a transfer through the memory slot at `addr` goes.
    fn slot(&self, addr: u64) -> Dest {
        Dest::Slot {
            addr,
            import: self.facts.imports.get(&addr).copied().flatten(),
        }
    }

    /// An internal code target held by a non-import rebased GOT slot (e.g.,
    /// static-PIE `R_*_RELATIVE` calls to musl/libc wrappers lacking unwind tables).
    fn rebased_code(&self, slot: u64) -> Option<u64> {
        if self.facts.imports.contains_key(&slot) {
            return None;
        }
        self.facts
            .rebased
            .get(&slot)
            .copied()
            .filter(|&to| self.facts.memory.is_code(to))
    }

    /// Queue `to`, reached with the register values in `tracker`, as a
    /// block of the function `walk` explores; a jump to another function's
    /// start is a tail call, and queues nothing.
    fn reach(&mut self, walk: &mut Walk, to: u64, tracker: &Tracker) {
        let local = to == walk.entry || !self.entries.contains(to);
        let code = local && self.facts.memory.code_near(&mut self.near, to).is_some();
        if code && walk.leaders.insert(to) {
            let values = walk.values.saturating_add(tracker.len());
            let tracker = if values <= PENDING_VALUES {
                walk.values = values;
                tracker.clone()
            } else {
                Tracker::new(self.decoder.address_width())
            };
            walk.pending.push((to, tracker));
        }
    }

    /// The case targets of the indirect jump at `addr`, as far as `tracker`
    /// knows its table. An unbounded table ends before a target past
    /// another function's start: the next table, of the next function
    /// (glibc's printf variants).
    fn table_targets(&mut self, addr: u64, flow: Flow, tracker: &Tracker) -> Vec<u64> {
        let Some(table) = tracker.jump(flow) else {
            return Vec::new();
        };
        let Self {
            facts,
            entries,
            asked,
            ..
        } = self;
        let mut crosses = |to: u64| {
            let (low, high) = (addr.min(to), addr.max(to));
            if low == high {
                return false;
            }
            let low = low.wrapping_add(1);
            if let Some(asked) = asked {
                asked.ranges.push((low, high));
            }
            entries.within(low, high)
        };
        // Read no further than the end: entries past it come out of no
        // budget.
        table
            .targets(&facts.memory, facts.table_entries)
            .take_while(|&to| table.bounded() || !crosses(to))
            .collect()
    }

    /// The function `walk` explored, from its instructions.
    fn finish(&mut self, mut walk: Walk) -> Explored {
        let entry = walk.entry;
        // In address order, once: the pages are sparse.
        let insns: Vec<(u64, Decoded)> = walk.insns.iter().collect();
        let (blocks, edges, exits) = self.graph(&walk, &insns);
        // McCabe's: edges - blocks + 2 per exit, as a count.
        let complexity = u64::from(edges)
            .saturating_add(2 * u64::from(exits))
            .saturating_sub(u64::from(blocks));
        let low = insns.first().map_or(entry, |&(addr, _)| addr);
        let high = insns
            .iter()
            .map(|&(addr, insn)| addr.saturating_add(u64::from(insn.len)))
            .max()
            .unwrap_or(entry);
        // Cases were counted as the walk read them.
        let refs = walk.refs.iter().filter(|r| r.kind != RefKind::Case).count();
        self.truncated |= refs > self.refs;
        self.refs = self.refs.saturating_sub(refs);
        walk.refs.sort_by_key(|r| (r.from, r.addr()));
        // The references outlive the walk, in the recovery returned: not the
        // room their vector grew to.
        walk.refs.shrink_to_fit();
        let thunk = self.thunk(entry);
        Explored {
            function: Function {
                entry,
                // Filled in once every function is known.
                name: None,
                size: high.saturating_sub(low),
                blocks,
                complexity: u32::try_from(complexity).unwrap_or(u32::MAX),
                refs: walk.refs,
            },
            detail: Detail {
                edges,
                thunk,
                // Filled in once every caller is known.
                found: Found::default(),
            },
            calls: walk.calls,
            mains: walk.mains,
            pointers: walk.pointers,
            tails: walk.tails,
            runs: runs(&insns),
            invalid: walk.invalid,
            unresolved: walk.unresolved,
        }
    }

    /// The first instruction from `cursor` up to `end` that no path of the
    /// function at `entry` decoded, past padding. `None` at `end`, at
    /// another function's start, and at bytes that do not decode: the
    /// unwind table was wrong, or the bytes are data.
    fn unreached(&mut self, entry: u64, end: u64, cursor: &mut u64, insns: &Insns) -> Option<u64> {
        self.decoder.reset();
        if let Some(asked) = &mut self.asked {
            asked.ranges.push((entry.min(end), end));
        }
        while *cursor < end {
            let at = *cursor;
            if let Some((addr, insn)) = insns.at_or_before(at) {
                let past = addr.saturating_add(u64::from(insn.len));
                if past > at {
                    *cursor = past;
                    continue;
                }
            }
            if at != entry && self.entries.contains(at) {
                return None;
            }
            let insn = self.decode_at(self.facts.memory.code(at)?, at)?;
            if insn.flow == Flow::Invalid {
                return None;
            }
            if !insn.pad {
                return Some(at);
            }
            *cursor = at.saturating_add(u64::from(insn.len));
        }
        None
    }

    /// Count blocks, edges and exit blocks: a block starts at each leader
    /// that was decoded and runs to its terminator or the next leader.
    fn graph(&self, walk: &Walk, insns: &[(u64, Decoded)]) -> (u32, u32, u32) {
        let Walk {
            entry,
            leaders,
            ends,
            cases,
            ..
        } = walk;
        let entry = *entry;
        // The instructions in address order, each with whether a block
        // starts there: a block's next instruction is then nearly always
        // the next element, found without a search.
        let mut starts = leaders.iter().copied().peekable();
        let insns: Vec<(u64, Decoded, bool)> = insns
            .iter()
            .map(|&(addr, insn)| {
                while starts.next_if(|&leader| leader < addr).is_some() {}
                (addr, insn, starts.next_if_eq(&addr).is_some())
            })
            .collect();
        let find = |addr: u64, hint: usize| match insns.get(hint) {
            Some(&(at, ..)) if at == addr => Some(hint),
            _ => insns.binary_search_by_key(&addr, |&(at, ..)| at).ok(),
        };
        let (mut blocks, mut edges, mut exits) = (0_u32, 0_u32, 0_u32);
        let firsts = insns
            .iter()
            .enumerate()
            .filter_map(|(i, &(.., leader))| leader.then_some(i));
        for first in firsts {
            blocks = blocks.saturating_add(1);
            let mut at = first;
            while let Some(&(addr, insn, _)) = insns.get(at) {
                // A conditional return or jump also runs into the next block.
                let falls = u32::from(insn.falls);
                let (out, exit) = match insn.exit {
                    Exit::Jump => (1, false),
                    Exit::Branch => (2, false),
                    Exit::Indirect => (
                        cases.get(&addr).copied().unwrap_or(0).saturating_add(falls),
                        true,
                    ),
                    Exit::Leaves => (falls, true),
                    Exit::Invalid => (0, true),
                    // A call that never returns.
                    Exit::Next if ends.contains(&addr) => (0, true),
                    // On to the next instruction: the block ends where
                    // another starts, or the code does.
                    Exit::Next => {
                        let next = addr.wrapping_add(u64::from(insn.len));
                        match find(next, at.saturating_add(1)) {
                            Some(found) if insns.get(found).is_some_and(|&(.., leader)| leader) => {
                                (1, false)
                            }
                            Some(found) => {
                                at = found;
                                continue;
                            }
                            // Falls into the next function.
                            None if next != entry && self.entries.contains(next) => (1, false),
                            None => (0, true),
                        }
                    }
                };
                edges = edges.saturating_add(out);
                exits = exits.saturating_add(u32::from(exit));
                break;
            }
        }
        (blocks, edges, exits)
    }
}

/// The contiguous address ranges a function's instructions occupy. Bytes
/// that do not decode are no instruction.
fn runs(insns: &[(u64, Decoded)]) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &(addr, insn) in insns.iter().filter(|(_, insn)| insn.exit != Exit::Invalid) {
        let end = addr.saturating_add(u64::from(insn.len));
        match runs.last_mut() {
            Some(last) if last.1 >= addr => last.1 = last.1.max(end),
            _ => runs.push((addr, end)),
        }
    }
    // Kept with the recovery, for the walk over calls.
    runs.shrink_to_fit();
    runs
}

/// The function starts the sweep finds at `insn`, at `addr`, whose bytes
/// start `code`, and how each was found: a frame set up where one may start
/// (after the end of a block, when `after_end`), a direct call, or a direct
/// jump to code that sets up a frame.
fn sweep_seeds(
    decoder: &Decoder<'_>,
    memory: &Memory<'_>,
    code: &[u8],
    addr: u64,
    insn: &Insn,
    after_end: bool,
) -> [Option<(u64, Found)>; 2] {
    let start = if let Some(entry) = decoder.entry_of(code, addr) {
        Some((entry, Found::SWEEP))
    } else {
        ((after_end || decoder.calls_open_frames())
            && addr.is_multiple_of(decoder.function_alignment())
            && decoder.starts_frame(code))
        .then_some((addr, Found::SWEEP))
    };
    let frames = |target| {
        memory
            .code(target)
            .is_some_and(|code| decoder.starts_frame(code))
    };
    // A small negative integer in a literal pool decodes as a call a few
    // bytes back (Arm's `0xfbfffffc`, `blx` six bytes back): no function
    // calls just behind itself. (A call to itself is `bl .`, a weak symbol
    // left unresolved; a call just ahead may be real: musl's `_start` calls
    // the `_start_c` that follows it.) The sweep reads one Arm mode; a call
    // into the other (a `blx` from A32) is more often a data word
    // (`0xfafafafa`) than code, and a walk follows the real ones.
    let here = addr & !1;
    let near = |target: u64| target < here && here.wrapping_sub(target) <= NEAR_BEHIND;
    let target = match insn.flow {
        Flow::Call(target)
            if (!decoder.calls_open_frames() || frames(target))
                && !near(target)
                && target & 1 == decoder.sweep_mode() =>
        {
            Some((target, Found::SWEEP))
        }
        Flow::Jump(target) if !decoder.frames_late() && frames(target) => {
            Some((target, Found::TAIL_CALL))
        }
        _ => None,
    };
    [start, target]
}

/// Where a sweep at `offset` of `bytes` goes on when it has just entered a
/// window as random as compressed or encrypted data: the window's end.
/// `window` is the one last judged.
fn past_random(bytes: &[u8], offset: usize, window: &mut usize) -> Option<usize> {
    if offset / WINDOW == *window {
        return None;
    }
    *window = offset / WINDOW;
    let start = window.saturating_mul(WINDOW);
    let end = start.saturating_add(WINDOW);
    bytes.get(start..end).is_some_and(random).then_some(end)
}

/// The bytes the sweep judges a window at a time.
const WINDOW: usize = 1024;

/// Whether `bytes` are as random as compressed or encrypted data: more than
/// 7.5 bits of entropy a byte. Machine code, even dense Thumb-2, stays
/// under 7.2 over a kilobyte; random bytes come to about 7.8.
fn random(bytes: &[u8]) -> bool {
    let mut counts = [0_u32; 256];
    for &byte in bytes {
        if let Some(count) = counts.get_mut(usize::from(byte)) {
            *count = count.saturating_add(1);
        }
    }
    let total = f64::from(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
    let entropy: f64 = counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = f64::from(count) / total;
            -p * p.log2()
        })
        .sum();
    entropy > 7.5
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ranges joined in one pass when a question comes are the ranges that
    /// joining each in as it came gives, however many come between
    /// questions.
    #[test]
    fn runs_joined_late_are_those_joined_as_they_come() {
        let mut x = 0x9e37_79b9_u32;
        let mut next = |most: u32| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            u64::from(x % most)
        };
        for batch in [1, 2, 5, 40, 400] {
            let (mut late, mut each) = (Runs::default(), Runs::default());
            for round in 0..400 / batch {
                for _ in 0..batch {
                    let start = next(4000);
                    let end = start + next(12);
                    late.insert(start, end);
                    each.insert(start, end);
                    each.settle();
                    // One at a time, whatever is joined already.
                    assert!(each.loose.is_empty());
                }
                late.settle();
                assert_eq!(late.joined, each.joined, "batch {batch} round {round}");
                assert_eq!(late.bytes(), each.bytes());
                let addr = next(4100);
                assert_eq!(late.contains(addr), each.contains(addr));
            }
            let reference: BTreeMap<u64, u64> = {
                let mut runs = Runs::default();
                for (&start, &end) in &late.joined {
                    runs.join(start, end);
                }
                runs.joined
            };
            assert_eq!(late.joined, reference);
            let mut last = None;
            for (&start, &end) in &late.joined {
                assert!(start < end && last.is_none_or(|last| last < start));
                last = Some(end);
            }
        }
    }

    /// The addresses gathered from the functions' references when asked
    /// are those their jumps and branches name, calls left out, whenever
    /// the functions came.
    #[test]
    fn reached_addresses_are_those_jumped_to() {
        let function = |entry: u64, refs: &[(u64, RefKind)]| {
            let refs = refs
                .iter()
                .map(|&(to, kind)| Ref::new(entry, crate::Dest::Code(to), kind));
            let function = Function {
                entry,
                refs: refs.collect(),
                ..Default::default()
            };
            (function, Detail::default())
        };
        let mut functions = vec![function(
            0x1000,
            &[
                (0x1004, RefKind::Jump),
                (0x2000, RefKind::Call),
                (0x11ff, RefKind::Branch),
                (0x1200, RefKind::Branch),
            ],
        )];
        let mut reached = Reached::default();
        assert!(reached.contains(&functions, 0x1004));
        assert!(reached.contains(&functions, 0x11ff));
        assert!(reached.contains(&functions, 0x1200));
        assert!(!reached.contains(&functions, 0x2000));
        assert!(!reached.contains(&functions, 0x1005));
        assert!(!reached.contains(&functions, 0x1204));
        functions.push(function(
            0x3000,
            &[(0x1005, RefKind::Jump), (u64::MAX, RefKind::Jump)],
        ));
        assert!(reached.contains(&functions, 0x1005));
        assert!(reached.contains(&functions, u64::MAX));
        assert!(reached.contains(&functions, 0x1004));
        assert!(!reached.contains(&functions, 0x3000));
    }

    #[test]
    fn randomness() {
        // A xorshift stream: random. A repeated instruction pattern: not.
        let mut x = 0x2545_f491_u32;
        let noise: Vec<u8> = (0..WINDOW)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x.to_le_bytes()[0]
            })
            .collect();
        assert!(random(&noise));
        let code: Vec<u8> = [0x55, 0x48, 0x89, 0xe5, 0xc3]
            .iter()
            .copied()
            .cycle()
            .take(WINDOW)
            .collect();
        assert!(!random(&code));
    }

    /// Instructions kept at addresses in no order, close together and far
    /// apart, at both ends of the address space and on both sides of page
    /// ends: each kept under its length, to tell them apart.
    fn kept() -> (Insns, BTreeMap<u64, u32>) {
        let (mut insns, mut model) = (Insns::default(), BTreeMap::new());
        let mut x = 0x9e37_79b9_7f4a_7c15_u64;
        let bases = [0, 0x40_1000, 0x7fff_ffc0, u64::MAX - 200];
        for len in 1..=2000_u32 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let addr = bases[(x % 4) as usize] + (x >> 8) % 201;
            let insn = Decoded {
                len,
                exit: Exit::Next,
                falls: false,
            };
            assert_eq!(insns.contains(addr), model.contains_key(&addr));
            insns.insert(addr, insn);
            model.insert(addr, len);
        }
        (insns, model)
    }

    #[test]
    fn instructions_come_back_in_address_order() {
        let (insns, model) = kept();
        assert!(model.contains_key(&0) && model.contains_key(&u64::MAX));
        let got: Vec<(u64, u32)> = insns.iter().map(|(addr, insn)| (addr, insn.len)).collect();
        let want: Vec<(u64, u32)> = model.into_iter().collect();
        assert_eq!(got, want);
        assert_eq!(Insns::default().iter().count(), 0);
    }

    #[test]
    fn the_instruction_at_or_before_an_address() {
        let (insns, model) = kept();
        // Every address kept, each neighbour, and some between the groups.
        let near = model
            .keys()
            .flat_map(|&addr| [addr.saturating_sub(1), addr, addr.saturating_add(1)]);
        for addr in near.chain([63, 64, 0x40_0fff, 0x7fff_ffbf, 1 << 40, u64::MAX]) {
            let got = insns.at_or_before(addr).map(|(at, insn)| (at, insn.len));
            let want = model
                .range(..=addr)
                .next_back()
                .map(|(&at, &len)| (at, len));
            assert_eq!(got, want, "at or before {addr:#x}");
        }
        assert!(Insns::default().at_or_before(u64::MAX).is_none());
    }
}
