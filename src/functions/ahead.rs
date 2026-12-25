//! The linear sweep taken ahead, in pieces, by threads a caller has to spare.
//!
//! A sweep is one pass over each code segment: where an instruction starts,
//! and what its decoder remembers, depend on everything before it. A piece
//! starts in the middle instead, with a decoder that remembers nothing, and
//! notes the places where its decoder again remembers nothing. When the
//! sweep proper reaches one of those places with its own decoder in the same
//! state, the two decode alike from there on, and the sweep takes what the
//! piece found instead of decoding the stretch again. A piece the sweep
//! never meets that way is dropped and its stretch swept as usual, so the
//! functions recovered are the same whichever pieces were taken, or none.
//!
//! No work is offered that the sweep may not use. A binary has pieces only
//! when its sweep is long enough to be worth sharing; the sweep offers them
//! as it goes, [`LEAD`] ahead of where it is, so a sweep that stops early
//! leaves at most that many swept for nothing, and no more are held at once.
//!
//! The functions are explored the same way once the sweep is over. Exploring
//! them one after another on the thread that recovers was nine tenths of a
//! large binary's recovery (the 110 MB of code in a Frida binding: 0.4 s of
//! sweep, 2.4 s of walks), while the threads that had swept sat idle. What a
//! walk finds depends on little that the walks before it change: which
//! addresses start functions, and how much of the budget is left. So the
//! starts the sweep left are cut into pieces of [`WALK_PIECE`] functions,
//! offered [`WALK_LEAD`] ahead of the one the recovery has come to, and
//! whoever takes one explores each of its functions as if no start had
//! changed since the sweep. The recovery takes such a walk in its turn when
//! no start it asked of has changed and the budget it took is there, and
//! explores the function itself otherwise: a walk that came to a question
//! only its turn can answer is not kept at all.

use std::fmt;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::{Early, Entries, Facts, WINDOW, Work, past_random, sweep_seeds};
use crate::isa::{Decoder, Memory};
use crate::{Binary, Found, Limits, Recovery};

/// The bytes of code in a piece: a whole number of the sweep's windows, so
/// that a piece judges the windows the sweep would.
/// Small under test, so that the golden binaries are swept in many pieces.
pub(super) const PIECE: usize = if cfg!(test) { 4 } else { 1024 } * WINDOW;

/// Pieces offered ahead of the one the sweep is in: as many as are worth
/// having swept at once, since the sweep takes a swept piece in a fraction
/// of the time it takes to sweep one.
const LEAD: usize = 8;
/// Most starts a piece keeps: they take no more memory than the code swept.
/// Real code calls once in forty bytes or so; a piece that finds more is
/// dropped.
const PIECE_SEEDS: usize = PIECE / size_of::<(u64, Found)>();
/// The functions in a piece explored ahead: a millisecond or two of walks,
/// far more than handing a piece to another thread costs.
/// Small under test, so that the golden binaries are explored in many pieces.
const WALK_PIECE: usize = if cfg!(test) { 3 } else { 128 };
/// Pieces of functions offered ahead of the one the recovery has come to.
/// It takes a piece explored in a tenth of the time exploring it took, so
/// this many threads at once can keep ahead of it, and the walks of no more
/// than this many pieces are held at a time.
const WALK_LEAD: usize = if cfg!(test) { 4 } else { 64 };
#[cfg(test)]
thread_local! {
    /// The walks explored ahead that the recoveries of this thread took in
    /// their turn, and those they could not: a test that compares
    /// recoveries says little if none came to either.
    pub(crate) static TALLY: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

/// Count a walk explored ahead as taken in its turn, if it `holds`.
#[cfg(test)]
pub(super) fn tally(holds: bool) {
    let (taken, not) = TALLY.get();
    TALLY.set(if holds {
        (taken.saturating_add(1), not)
    } else {
        (taken, not.saturating_add(1))
    });
}

/// Most places kept where the sweep may join a piece.
const JOINS: usize = 256;
/// Instructions from a piece's start among which those places lie: past
/// them a sweep that has not joined sweeps the stretch itself.
const JOIN_REACH: usize = 4096;

/// A place the sweep may join a piece: the piece's decoder was clean there.
struct Join {
    /// Where, in the segment.
    offset: usize,
    /// Starts the piece had found before it.
    seeds: usize,
    /// Instructions the piece had decoded before it.
    decoded: usize,
}

/// What sweeping one stretch of a segment found.
pub(super) struct Piece<'a> {
    /// Where the sweep goes on: the first instruction past the stretch.
    pub(super) end: usize,
    /// The window last judged.
    pub(super) window: usize,
    /// The decoder as the stretch left it.
    pub(super) decoder: Decoder<'a>,
    /// The starts found, in the sweep's order.
    seeds: Vec<(u64, Found)>,
    /// Instructions decoded.
    decoded: usize,
    joins: Vec<Join>,
}

impl Piece<'_> {
    /// The place of `offset` among the joins, when the piece's decoder was
    /// clean there.
    fn join(&self, offset: usize) -> Option<&Join> {
        let at = self
            .joins
            .binary_search_by_key(&offset, |join| join.offset)
            .ok()?;
        self.joins.get(at)
    }

    /// The instructions the piece decoded from `offset` on, when the sweep
    /// may join it there.
    pub(super) fn decoded_from(&self, offset: usize) -> Option<usize> {
        let join = self.join(offset)?;
        Some(self.decoded.saturating_sub(join.decoded))
    }

    /// The starts the piece found from `offset` on, in the sweep's order.
    pub(super) fn seeds_from(&self, offset: usize) -> &[(u64, Found)] {
        self.join(offset)
            .and_then(|join| self.seeds.get(join.seeds..))
            .unwrap_or_default()
    }
}

/// Sweep `stretch` of the code segment `bytes`, mapped at `base`, as
/// [`sweep_segment`](super::Work::sweep_segment) does for a set whose sweep
/// may be taken in pieces. `None` when it finds more than a piece keeps.
fn sweep_piece<'a>(
    mut decoder: Decoder<'a>,
    memory: &Memory<'a>,
    base: u64,
    bytes: &'a [u8],
    stretch: Range<usize>,
) -> Option<Piece<'a>> {
    let step = usize::try_from(decoder.alignment()).unwrap_or(1);
    let mode = decoder.sweep_mode();
    decoder.reset();
    let (mut seeds, mut joins) = (Vec::new(), Vec::new());
    let (mut offset, mut window, mut decoded) = (stretch.start, usize::MAX, 0_usize);
    while offset < stretch.end
        && let Some(rest) = bytes.get(offset..).filter(|rest| !rest.is_empty())
    {
        if decoded < JOIN_REACH && joins.len() < JOINS && decoder.clean() {
            joins.push(Join {
                offset,
                seeds: seeds.len(),
                decoded,
            });
        }
        if let Some(end) = past_random(bytes, offset, &mut window) {
            offset = end;
            decoder.reset();
            continue;
        }
        let addr = base.wrapping_add(offset as u64) | mode;
        let insn = decoder.decode(rest, addr);
        decoded = decoded.saturating_add(1);
        seeds.extend(
            sweep_seeds(&decoder, memory, rest, addr, &insn, false)
                .into_iter()
                .flatten(),
        );
        if seeds.len() > PIECE_SEEDS {
            return None;
        }
        let len = usize::try_from(insn.len).unwrap_or(usize::MAX).max(step);
        offset = offset.saturating_add(len);
    }
    Some(Piece {
        end: offset,
        window,
        decoder,
        seeds,
        decoded,
        joins,
    })
}

/// A piece, from before anyone sweeps it until the sweep is past it.
enum Slot<'a> {
    /// Not swept yet.
    Free,
    /// Swept, and not yet taken by the sweep.
    Swept(Piece<'a>),
    /// Taken by the sweep, or of no use to it.
    Spent,
}

/// A piece of the functions to explore, from before anyone explores it
/// until the recovery is past it.
enum Walked {
    /// Not explored yet.
    Free,
    /// Each function's walk, in order, where it is one its turn may take.
    Explored(Vec<Option<Early>>),
    /// Taken by the recovery, or of no use to it.
    Spent,
}

/// The functions known when the sweep ended, for exploring ahead of the
/// recovery, in pieces.
struct Walks<'a> {
    /// What every walk reads of the image.
    facts: Arc<Facts<'a>>,
    decoder: Decoder<'a>,
    /// The starts as the sweep left them, in address order: the order the
    /// recovery explores them in.
    starts: Arc<[(u64, Found)]>,
    /// The instructions and references the walks ahead may yet spend
    /// between them: what the recovery had left of its own when the sweep
    /// ended, so that a file made to be walked over and over from each of
    /// its starts costs them what it costs the recovery, not that once
    /// for every start.
    budget: AtomicUsize,
    refs: AtomicUsize,
    /// The most of each that one walk may spend: a [`WALK_LEAD`]th of what
    /// there was, so that the walks under way at once, each begun with all
    /// that was left, overspend it by no more than it was. No function of
    /// a binary that fits the budget is as long.
    most: (usize, usize),
    /// One for every [`WALK_PIECE`] starts.
    pieces: Vec<Mutex<Walked>>,
    /// Pieces below this number have been offered.
    offered: AtomicUsize,
}

impl Walks<'_> {
    /// Explore the functions of the piece of this number, each as if no
    /// start had changed since the sweep.
    fn explore(&self, piece: usize) -> Vec<Option<Early>> {
        let first = piece.saturating_mul(WALK_PIECE);
        let last = first.saturating_add(WALK_PIECE).min(self.starts.len());
        let mut work = Work::new(
            Arc::clone(&self.facts),
            self.decoder.clone(),
            0,
            0,
            Entries::Past(Arc::clone(&self.starts)),
        );
        let starts = self.starts.get(first..last).unwrap_or_default();
        let walk = |&(entry, _): &(u64, Found)| {
            let budget = self.budget.load(Ordering::Relaxed).min(self.most.0);
            let refs = self.refs.load(Ordering::Relaxed).min(self.most.1);
            let early = work.explore_early(entry, budget, refs);
            // Spent whether or not the walk is one to keep.
            spend(&self.budget, budget.saturating_sub(work.budget));
            spend(&self.refs, refs.saturating_sub(work.refs));
            early
        };
        starts.iter().map(walk).collect()
    }
}

/// Take `spent` from what is `left`, as far as it goes.
fn spend(left: &AtomicUsize, spent: usize) {
    let mut now = left.load(Ordering::Relaxed);
    while let Err(other) = left.compare_exchange_weak(
        now,
        now.saturating_sub(spent),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        now = other;
    }
}

/// A code segment and its pieces.
struct Segment<'a> {
    base: u64,
    bytes: &'a [u8],
    pieces: Vec<Mutex<Slot<'a>>>,
}

/// The linear sweep [`recover`](crate::recover) begins with, for a caller
/// with threads to spare to take ahead of it, in pieces.
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let bytes = std::fs::read("a.out")?;
/// let bin = binform::parse(&bytes)?;
/// let ahead = binform::Presweep::new(&bin, &binform::Limits::DEFAULT);
/// let recovery = std::thread::scope(|scope| {
///     let ahead = &ahead;
///     ahead.recover(|piece| drop(scope.spawn(move || ahead.sweep(piece))))
/// });
/// # Ok(())
/// # }
/// ```
///
/// [`recover`](Self::recover) offers each piece shortly before it needs it,
/// waits for none but one being swept as it gets there, and sweeps itself
/// whatever no one took: what it returns is what
/// [`recover`](crate::recover) returns, whichever pieces were swept.
///
/// A binary with little code has no pieces, and is recovered as
/// [`recover`](crate::recover) does it. Of one with more, a few megabytes
/// are swept ahead at a time, and what they found is kept in no more memory
/// than that code.
pub struct Presweep<'a> {
    image: &'a Binary<'a>,
    limits: Limits,
    /// What sweeps a piece, when the binary's architecture is known.
    tools: Option<(Memory<'a>, Decoder<'a>)>,
    /// The code segments, in the order the sweep takes them.
    segments: Vec<Segment<'a>>,
    /// Pieces below this number have been offered, and may be swept: none
    /// once the sweep is over.
    offered: AtomicUsize,
    /// The functions to explore ahead, from when the sweep is over until
    /// the recovery is.
    walks: Mutex<Option<Arc<Walks<'a>>>>,
}

impl fmt::Debug for Presweep<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Presweep")
            .field("limits", &self.limits)
            .field("pieces", &self.pieces())
            .finish_non_exhaustive()
    }
}

impl<'a> Presweep<'a> {
    /// The sweep of `bin`, with nothing swept yet, for a recovery that does
    /// no more work than `limits` allow.
    #[must_use]
    pub fn new(bin: &'a Binary<'a>, limits: &Limits) -> Self {
        let mut ahead = Self {
            image: bin,
            limits: *limits,
            tools: None,
            segments: Vec::new(),
            offered: AtomicUsize::new(0),
            walks: Mutex::new(None),
        };
        // Most binaries have no stretch to take ahead, and cost nothing
        // here: an architecture swept in one pass, or less code than two
        // pieces in every segment.
        let large = |executable: bool, bytes: &[u8]| executable && bytes.len() > PIECE;
        let Some(arch) = bin.arch.filter(|&arch| {
            Decoder::sweeps_in_pieces(arch)
                && bin.segments.iter().any(|s| large(s.executable, &s.bytes))
        }) else {
            return ahead;
        };
        let memory = Memory::for_arch(&bin.segments, arch);
        // An instruction is a byte at least: so many pieces hold no more
        // instructions than the limit.
        let mut left = limits.instructions / PIECE;
        ahead.segments = memory
            .spans()
            .filter(|span| large(span.executable, span.bytes))
            .map(|span| {
                let count = span.bytes.len().div_ceil(PIECE).min(left);
                left = left.saturating_sub(count);
                // The sweep is in the first stretch before anyone else.
                let pieces = (0..count)
                    .map(|piece| Mutex::new(if piece == 0 { Slot::Spent } else { Slot::Free }))
                    .collect();
                Segment {
                    base: span.addr,
                    bytes: span.bytes,
                    pieces,
                }
            })
            .collect();
        ahead.tools = Some((memory, Decoder::new(bin, arch)));
        ahead
    }

    /// How many pieces there are: none for a binary whose sweep is not
    /// worth taking in pieces, which is most. Making a `Presweep` for one
    /// costs nothing, and [`recover`](Self::recover) is then
    /// [`recover`](crate::recover).
    #[must_use]
    pub fn pieces(&self) -> usize {
        self.segments
            .iter()
            .map(|segment| segment.pieces.len())
            .sum()
    }

    /// Sweep the piece of this number, which [`recover`](Self::recover)
    /// offered. Does nothing for a piece not offered, one swept or being
    /// swept, and one the sweep is already past: a call that comes late
    /// costs nothing.
    ///
    /// The numbers past [`pieces`](Self::pieces) are pieces of the
    /// functions the sweep found, offered once it is over: taking one
    /// explores its functions ahead of the recovery, which uses each walk
    /// that its own turn would have made the same.
    pub fn sweep(&self, piece: usize) {
        let Some((memory, decoder)) = &self.tools else {
            return;
        };
        if let Some(piece) = piece.checked_sub(self.pieces()) {
            self.explore(piece);
            return;
        }
        if piece >= self.offered.load(Ordering::Acquire) {
            return;
        }
        let mut before = 0_usize;
        let Some((segment, piece)) = self.segments.iter().find_map(|segment| {
            let within = piece
                .checked_sub(before)
                .filter(|&at| at < segment.pieces.len());
            before = before.saturating_add(segment.pieces.len());
            Some((segment, within?))
        }) else {
            return;
        };
        let Some(Ok(mut slot)) = segment.pieces.get(piece).map(Mutex::try_lock) else {
            return;
        };
        if matches!(*slot, Slot::Free) {
            let start = piece.saturating_mul(PIECE);
            let stretch = start..start.saturating_add(PIECE).min(segment.bytes.len());
            *slot = sweep_piece(
                decoder.clone(),
                memory,
                segment.base,
                segment.bytes,
                stretch,
            )
            .map_or(Slot::Spent, Slot::Swept);
        }
    }

    /// Explore the piece of this number of the functions to explore ahead,
    /// when it was offered and no one has taken it.
    fn explore(&self, piece: usize) {
        // Held only to copy the pointer: the recovery is never kept waiting
        // for a piece under way to give them up.
        let walks = self.walks.lock().ok().and_then(|walks| walks.clone());
        let Some(walks) = walks else {
            return;
        };
        if piece >= walks.offered.load(Ordering::Acquire) {
            return;
        }
        let Some(Ok(mut slot)) = walks.pieces.get(piece).map(Mutex::try_lock) else {
            return;
        };
        if matches!(*slot, Walked::Free) {
            *slot = Walked::Explored(walks.explore(piece));
        }
    }

    /// What [`recover`](crate::recover) returns for the binary and limits
    /// this was made with. `offer` is called with the number of each piece
    /// as the recovery nears it, in order, from this thread: whoever has
    /// time to spare may [`sweep`](Self::sweep) it.
    #[must_use]
    pub fn recover(&self, mut offer: impl FnMut(usize)) -> Recovery {
        let lead = Lead {
            ahead: self,
            offer: &mut offer,
            walks: None,
            at: 0,
            walked: Vec::new(),
            next: 0,
        };
        super::recover(self.image, &self.limits, Some(lead), &[]).0
    }
}

/// A [`Presweep`] in the hands of the sweep, which offers its pieces and
/// takes them.
pub(crate) struct Lead<'p, 'a> {
    ahead: &'p Presweep<'a>,
    offer: &'p mut dyn FnMut(usize),
    /// The functions offered for exploring ahead, once the sweep is over.
    walks: Option<Arc<Walks<'a>>>,
    /// The piece of them the recovery has come to, and what is left of the
    /// walks taken of it.
    at: usize,
    walked: Vec<Option<Early>>,
    /// Which of them it is likely to ask for next: the one after the last.
    next: usize,
}

impl<'a> Lead<'_, 'a> {
    /// The piece that starts at or before `offset` of the code segment
    /// `bytes` at `base`, when one was swept; the sweep is past it now. The
    /// pieces that follow it are offered.
    pub(super) fn take(&mut self, base: u64, bytes: &[u8], offset: usize) -> Option<Piece<'a>> {
        let mut before = 0_usize;
        let segment = self.ahead.segments.iter().find(|segment| {
            let found = segment.base == base && segment.bytes.len() == bytes.len();
            if !found {
                before = before.saturating_add(segment.pieces.len());
            }
            found
        })?;
        let at = offset / PIECE;
        let here = before.saturating_add(at);
        let reach = here.saturating_add(LEAD).min(self.ahead.pieces());
        let offered = self.ahead.offered.load(Ordering::Relaxed);
        for piece in offered.max(here.saturating_add(1))..reach {
            self.ahead
                .offered
                .store(piece.saturating_add(1), Ordering::Release);
            (self.offer)(piece);
        }
        let mut slot = segment.pieces.get(at)?.lock().ok()?;
        match std::mem::replace(&mut *slot, Slot::Spent) {
            Slot::Swept(piece) => Some(piece),
            Slot::Free | Slot::Spent => None,
        }
    }
}

impl<'a> Lead<'_, 'a> {
    /// The sweep is over: a piece not yet swept is of no use.
    pub(super) fn swept(&mut self) {
        self.ahead.offered.store(0, Ordering::Release);
    }

    /// Offer the functions `work` knows, now that the sweep is over, for
    /// exploring ahead of their turn, within the instructions and
    /// references it has left. False when they are not worth sharing: a binary
    /// with no pieces to sweep, or few functions.
    pub(super) fn explore_ahead(&mut self, work: &Work<'a>) -> bool {
        if self.ahead.pieces() == 0 || work.entries.len() < 2 * WALK_PIECE {
            return false;
        }
        let starts: Arc<[(u64, Found)]> = work.entries.all().into();
        let pieces = (0..starts.len().div_ceil(WALK_PIECE))
            .map(|_| Mutex::new(Walked::Free))
            .collect();
        let walks = Arc::new(Walks {
            facts: Arc::clone(&work.facts),
            decoder: work.decoder.clone(),
            starts,
            budget: AtomicUsize::new(work.budget),
            refs: AtomicUsize::new(work.refs),
            most: (work.budget / WALK_LEAD, work.refs / WALK_LEAD),
            pieces,
            offered: AtomicUsize::new(0),
        });
        let Ok(mut shared) = self.ahead.walks.lock() else {
            return false;
        };
        *shared = Some(Arc::clone(&walks));
        drop(shared);
        self.walks = Some(walks);
        self.offer_walks(0);
        true
    }

    /// Offer the pieces of functions not yet offered, up to [`WALK_LEAD`]
    /// past the piece of this number.
    fn offer_walks(&mut self, piece: usize) {
        let Some(walks) = &self.walks else {
            return;
        };
        let reach = piece
            .saturating_add(1)
            .saturating_add(WALK_LEAD)
            .min(walks.pieces.len());
        let sweeps = self.ahead.pieces();
        for next in walks.offered.load(Ordering::Relaxed).max(piece)..reach {
            walks
                .offered
                .store(next.saturating_add(1), Ordering::Release);
            (self.offer)(sweeps.saturating_add(next));
        }
    }

    /// What exploring the function at `entry` ahead of its turn found, when
    /// someone did and the walk may be one its turn would make. The
    /// recovery comes to the functions in the order they were offered in;
    /// one it comes back to later has no walk kept.
    pub(super) fn explored(&mut self, entry: u64) -> Option<Early> {
        let walks = self.walks.as_ref()?;
        // The recovery asks in the order of the starts: the one after the
        // last it asked for needs no search (a twentieth of what it did
        // for a large binary, searched for every time).
        let index = match walks.starts.get(self.next) {
            Some(&(start, _)) if start == entry => self.next,
            _ => {
                let found = walks
                    .starts
                    .binary_search_by_key(&entry, |&(start, _)| start);
                found.ok()?
            }
        };
        self.next = index.saturating_add(1);
        let piece = index / WALK_PIECE;
        if piece < self.at {
            return None;
        }
        if piece > self.at || self.walked.is_empty() {
            self.at = piece;
            self.offer_walks(piece);
            // Waits for a piece being explored: for walks under way that
            // this thread would else make itself.
            let walks = self.walks.as_ref()?;
            let mut slot = walks.pieces.get(piece)?.lock().ok()?;
            let taken = std::mem::replace(&mut *slot, Walked::Spent);
            drop(slot);
            self.walked = match taken {
                Walked::Explored(walked) => walked,
                // No one took it: none of its walks will be asked for again.
                Walked::Free | Walked::Spent => vec![None],
            };
        }
        self.walked.get_mut(index % WALK_PIECE)?.take()
    }
}

/// The recovery is over: nothing swept or explored ahead is of use.
impl Drop for Lead<'_, '_> {
    fn drop(&mut self) {
        self.ahead.offered.store(0, Ordering::Release);
        if let Some(walks) = &self.walks {
            walks.offered.store(0, Ordering::Release);
        }
        if let Ok(mut shared) = self.ahead.walks.lock() {
            *shared = None;
        }
    }
}
