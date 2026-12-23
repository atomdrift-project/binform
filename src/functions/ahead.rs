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

use std::fmt;
use std::ops::Range;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{WINDOW, past_random, sweep_seeds};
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
    pub fn sweep(&self, piece: usize) {
        let Some((memory, decoder)) = &self.tools else {
            return;
        };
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

    /// What [`recover`](crate::recover) returns for the binary and limits
    /// this was made with. `offer` is called with the number of each piece
    /// as the sweep nears it, in order, from this thread: whoever has time
    /// to spare may [`sweep`](Self::sweep) it.
    #[must_use]
    pub fn recover(&self, mut offer: impl FnMut(usize)) -> Recovery {
        let lead = Lead {
            ahead: self,
            offer: &mut offer,
        };
        super::recover(self.image, &self.limits, Some(lead), &[]).0
    }
}

/// A [`Presweep`] in the hands of the sweep, which offers its pieces and
/// takes them.
pub(crate) struct Lead<'p, 'a> {
    ahead: &'p Presweep<'a>,
    offer: &'p mut dyn FnMut(usize),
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

/// The sweep is over: a piece not yet swept is of no use.
impl Drop for Lead<'_, '_> {
    fn drop(&mut self) {
        self.ahead.offered.store(0, Ordering::Release);
    }
}
