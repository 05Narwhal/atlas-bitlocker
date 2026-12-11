// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The body of the `bitlocker_write` fuzz target (`fuzzing` feature, and the
//! crate's own tests, which check that the seeds reach the writes).
//!
//! The input is an op script followed by the whole source: one byte for the
//! number of writes (at most [`MAX_OPS`]), then eight bytes per write (offset
//! `u32`, length `u16`, fill byte, step byte, all little-endian), then the
//! volume. The volume is opened writable with an 8-round key stretch and
//! unlocked with [`PASSWORD`]. Each write must:
//!
//! - fail when it leaves the volume, and leave later writes allowed;
//! - fail when it touches a reserved range, change no byte of the medium, and
//!   make every later write fail;
//! - read back through the target as written when it succeeds.
//!
//! At the end a fresh reader over the medium's bytes reads every successful
//! write back as the model says (later writes over earlier ones). A panic is
//! the bug.

use std::ops::Range;
use std::sync::Arc;

use atlas_fs_core::io::block::{BlockSource, MemSource, MemTarget};

use crate::bitlocker::{self, Limits};

/// The secret every seed is made with.
pub const PASSWORD: &str = "atlas-test";
/// The key stretch the seeds are made with.
pub const LIMITS: Limits = Limits { stretch_rounds: 8 };
/// The most writes one input runs.
pub const MAX_OPS: usize = 16;
/// Bytes one op takes in the script.
pub const OP_LEN: usize = 8;
/// The longest write.
pub const MAX_WRITE: usize = 9000;

/// One write of the script.
#[derive(Clone, Copy, Debug)]
pub struct Op {
    pub offset: u32,
    pub len: u16,
    pub fill: u8,
    pub step: u8,
}

impl Op {
    /// The bytes this op writes.
    fn bytes(self) -> Vec<u8> {
        let len = usize::from(self.len).min(MAX_WRITE);
        let mut v = self.fill;
        (0..len)
            .map(|_| {
                let b = v;
                v = v.wrapping_add(self.step);
                b
            })
            .collect()
    }

    /// The script form of `ops`, to put before a volume.
    pub fn script(ops: &[Op]) -> Vec<u8> {
        let mut out = vec![u8::try_from(ops.len().min(MAX_OPS)).unwrap_or(0)];
        for op in ops.iter().take(MAX_OPS) {
            out.extend_from_slice(&op.offset.to_le_bytes());
            out.extend_from_slice(&op.len.to_le_bytes());
            out.push(op.fill);
            out.push(op.step);
        }
        out
    }
}

/// Splits `data` into the ops and the volume.
fn parse(data: &[u8]) -> Option<(Vec<Op>, &[u8])> {
    let (&count, rest) = data.split_first()?;
    let count = usize::from(count) % (MAX_OPS + 1);
    let script_len = count.checked_mul(OP_LEN)?;
    let script = rest.get(..script_len)?;
    let image = rest.get(script_len..)?;
    let ops = script
        .as_chunks::<OP_LEN>()
        .0
        .iter()
        .map(|c| Op {
            offset: u32::from_le_bytes([c[0], c[1], c[2], c[3]]),
            len: u16::from_le_bytes([c[4], c[5]]),
            fill: c[6],
            step: c[7],
        })
        .collect();
    Some((ops, image))
}

fn overlaps(a: &Range<u64>, b: &Range<u64>) -> bool {
    a.start < b.end && b.start < a.end
}

/// Runs one input; returns how many writes succeeded.
pub fn run(data: &[u8]) -> usize {
    let Some((ops, image)) = parse(data) else {
        return 0;
    };
    let mem = Arc::new(MemTarget::new(image.to_vec()));
    let Ok(volume) = bitlocker::open_writable_with_limits(mem.clone(), LIMITS) else {
        return 0;
    };
    let Ok(target) = volume.unlock_target(PASSWORD) else {
        return 0;
    };
    let reserved = volume.reserved_ranges();
    let len = target.len();
    let mut failed = false;
    let mut done: Vec<(u64, Vec<u8>)> = Vec::new();
    for op in ops {
        let bytes = op.bytes();
        let offset = u64::from(op.offset);
        let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let range = offset..offset.saturating_add(total);
        let inside = range.end <= len;
        let reserved_hit = !bytes.is_empty() && reserved.iter().any(|r| overlaps(r, &range));
        let before = (inside && reserved_hit && !failed).then(|| mem.snapshot());
        let result = target.write_at(offset, &bytes);
        if !inside {
            assert!(result.is_err(), "a write past the end succeeded: {op:?}");
            continue;
        }
        if bytes.is_empty() {
            // Nothing to write: `Ok` before the latch is looked at, and
            // nothing changes either way.
            continue;
        }
        if failed {
            assert!(
                result.is_err(),
                "a write after a refused one succeeded: {op:?}"
            );
            continue;
        }
        if reserved_hit {
            assert!(
                result.is_err(),
                "a write into reserved space succeeded: {op:?}"
            );
            if let Some(before) = before {
                assert!(
                    before == mem.snapshot(),
                    "a refused write changed the medium: {op:?}"
                );
            }
            failed = true;
            continue;
        }
        if result.is_err() {
            // A volume whose mapping does not hold (the reader refuses a
            // sector): the error is the answer; stop here, the latch state
            // is not the fuzzer's to guess.
            break;
        }
        let mut back = vec![0u8; bytes.len()];
        if target.read_at(offset, &mut back).is_ok() {
            assert!(back == bytes, "the target reads a write back wrong: {op:?}");
        }
        done.push((offset, bytes));
    }
    if done.is_empty() {
        return 0;
    }
    // A fresh reader over what the medium holds now.
    let source: Arc<dyn BlockSource> = Arc::new(MemSource::new(mem.snapshot()));
    let Ok(fresh) =
        bitlocker::open_with_limits(source, LIMITS).and_then(|v| v.unlock_source(PASSWORD))
    else {
        // A header that does not say its sector size (To Go on exFAT) is read
        // with the size whose relocated boot sector decrypts to one: a write
        // over the volume's first sector that is not a boot sector leaves no
        // size to read with. The file system writer above keeps its boot
        // sector, so only that case may end here.
        let unsaid = image.get(11..13) == Some(&[0, 0][..]);
        let first_sector = done.iter().any(|(at, _)| *at < 512);
        assert!(
            unsaid && first_sector,
            "the written volume no longer unlocks"
        );
        return done.len();
    };
    for (i, (offset, bytes)) in done.iter().enumerate() {
        let mut expect = bytes.clone();
        let end = offset.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        for (later_off, later) in done.iter().skip(i.saturating_add(1)) {
            let later_end =
                later_off.saturating_add(u64::try_from(later.len()).unwrap_or(u64::MAX));
            let from = (*offset).max(*later_off);
            let to = end.min(later_end);
            for at in from..to {
                let (Ok(e), Ok(l)) = (
                    usize::try_from(at - offset),
                    usize::try_from(at - later_off),
                ) else {
                    continue;
                };
                if let (Some(slot), Some(&b)) = (expect.get_mut(e), later.get(l)) {
                    *slot = b;
                }
            }
        }
        let mut got = vec![0u8; bytes.len()];
        fresh
            .read_at(*offset, &mut got)
            .expect("a fresh reader cannot read a range that was written");
        assert!(
            got == expect,
            "a fresh reader reads a write back wrong at {offset}"
        );
    }
    done.len()
}
