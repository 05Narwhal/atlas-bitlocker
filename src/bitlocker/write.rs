// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Writing through an unlocked BitLocker volume.
//!
//! [`BitLockerTarget`] is the exact inverse of the reader's decryption: a
//! write at a volume offset goes to the same place the read of that offset
//! comes from (the first sectors to their relocated copy, the rest where they
//! are), each sector encrypted with the full volume key and the IV the
//! reader decrypts with (XTS: the sector number; CBC: the sector's byte
//! offset encrypted with the key). A write that does not cover whole sectors
//! reads the sector, changes the bytes it covers and writes the sector back.
//!
//! What it refuses, so that the volume stays read-only
//! ([`BitLocker::write_check`]): a volume that is not fully encrypted (the
//! block header's encrypted size is not the volume size, or its conversion
//! state is not the 4 and 4 that Windows writes on a finished volume; both
//! measured on volumes Windows made). The elephant diffuser and Windows
//! Vista volumes never open at all.
//!
//! What it never writes ([`BitLocker::reserved_ranges`]): the three FVE
//! metadata blocks and the stored copy of the volume's first sectors. A write
//! that touches one is refused and the target is marked failed (every later
//! write is refused too): the file system above wrote into space Windows
//! reserved, which means its free-space map is wrong. The first sectors of
//! the raw volume (BitLocker's own boot sector) cannot be reached through
//! the target at all: the volume's first sectors are stored elsewhere.

use std::ops::Range;
use std::sync::{Arc, Mutex};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};
use atlas_luks::source::SectorCipher;

use super::{BitLocker, BitLockerSource, Header, build_cipher};

/// What Windows reserves for one FVE metadata block: 16 clusters of 4 KiB,
/// the extent of the `FVE2.{...}.N` file that owns it (measured on volumes
/// Windows made; the next object, the stored header copy, starts exactly 64
/// KiB after the first block). A block's own data is a few hundred bytes.
const METADATA_REGION: u64 = 64 << 10;
/// The writable volume and the byte ranges it never writes
/// ([`BitLocker::unlock_target_with_ranges`]).
pub type TargetWithRanges = (Arc<dyn BlockTarget>, Vec<Range<u64>>);
/// The most bytes encrypted and written in one go.
const MAX_RUN: usize = 1 << 20;
/// What Windows writes in the block header's two state words of a volume that
/// is fully encrypted.
const STATE_ENCRYPTED: u16 = 4;

fn refuse(reason: &'static str) -> Error {
    Error::ReadOnly {
        reason: reason.into(),
    }
}

impl BitLocker {
    /// Whether this volume may be written: `Ok` or `Error::ReadOnly` with the
    /// reason. Needs [`super::open_writable`]. Reads nothing.
    pub fn write_check(&self) -> Result<()> {
        self.write_check_on(&self.header)
    }

    /// [`BitLocker::write_check`] against `h`: the parsed header, or the one
    /// resolved at unlock for a header that does not say its sector size.
    fn write_check_on(&self, h: &Header) -> Result<()> {
        if self.target.is_none() {
            return Err(refuse("the BitLocker volume was opened read-only"));
        }
        if h.encrypted_raw != h.volume_len {
            return Err(refuse(
                "the BitLocker volume is not fully encrypted (a conversion is in progress or paused), so it stays read-only",
            ));
        }
        if h.state != (STATE_ENCRYPTED, STATE_ENCRYPTED) {
            return Err(refuse(
                "the BitLocker volume is not in the fully encrypted state, so it stays read-only",
            ));
        }
        let sector = u64::from(h.sector_size);
        if h.header_len == 0 {
            // The volume's first sectors would then be stored where they are
            // read from, on BitLocker's own boot sector: the first write
            // there would end the volume.
            return Err(refuse(
                "the BitLocker volume keeps no copy of its first sectors",
            ));
        }
        if h.header_off < h.header_len {
            // The stored copy would overlap the boot sectors it replaces.
            return Err(refuse("the BitLocker volume header copy is misplaced"));
        }
        let ranges = reserved_for(h);
        let named = h.meta_offsets.iter().filter(|&&o| o != 0).count();
        if named == 0 || ranges.is_empty() {
            return Err(refuse("the BitLocker volume names no metadata block"));
        }
        for r in &ranges {
            let inside = r.end <= h.volume_len;
            let aligned = r.start.is_multiple_of(sector) && r.end.is_multiple_of(sector);
            if !(inside && aligned) {
                return Err(refuse("a BitLocker metadata block lies outside the volume"));
            }
        }
        Ok(())
    }

    /// The byte ranges of the decrypted volume that BitLocker owns: the
    /// three metadata blocks (64 KiB each, or what the block
    /// needs when that is more) and the stored copy of the volume's first
    /// sectors. The file system above must have them marked used.
    ///
    /// Read from the parsed header: one that does not say its sector size
    /// (BitLocker To Go on exFAT) is taken as 512 here, so the stored copy's
    /// length can fall short until the key is known. The ranges the writer
    /// keeps are [`BitLocker::unlock_target_with_ranges`]'s.
    pub fn reserved_ranges(&self) -> Vec<Range<u64>> {
        reserved_for(&self.header)
    }

    /// The writable decrypted volume and the ranges it never writes, when
    /// `secret` opens a key protector and the write check passes on the
    /// header the volume is read with (for a header that does not say its
    /// sector size, the one found at unlock). Needs [`super::open_writable`].
    ///
    /// `Error::ReadOnly` when the volume must not be written; the errors of
    /// [`BitLocker::unlock_source`] otherwise.
    pub fn unlock_target_with_ranges(&self, secret: &str) -> Result<TargetWithRanges> {
        self.write_check()?;
        let Some(raw) = self.target.as_ref() else {
            return Err(refuse("the BitLocker volume was opened read-only"));
        };
        let (method, fvek) = self.unlock_keys(secret)?;
        let resolved = self.resolved(method, &fvek)?;
        let h = resolved.get();
        self.write_check_on(h)?;
        let reserved = reserved_for(h);
        let read = self.read_view(h, method, &fvek, Arc::clone(&self.source))?;
        let (cipher, iv_step) = build_cipher(method, &fvek, h.sector_size)?;
        let target: Arc<dyn BlockTarget> = Arc::new(BitLockerTarget {
            raw: Arc::clone(raw),
            read,
            cipher,
            iv_step,
            reserved: reserved.clone(),
            failed: Mutex::new(false),
        });
        Ok((target, reserved))
    }

    /// [`BitLocker::unlock_target_with_ranges`] without the ranges.
    pub fn unlock_target(&self, secret: &str) -> Result<Arc<dyn BlockTarget>> {
        self.unlock_target_with_ranges(secret)
            .map(|(target, _)| target)
    }
}

/// The byte ranges of the decrypted volume BitLocker owns, by header `h`
/// ([`BitLocker::reserved_ranges`]).
fn reserved_for(h: &Header) -> Vec<Range<u64>> {
    let sector = u64::from(h.sector_size).max(1);
    let need = u64::from(h.meta_len)
        .saturating_add(64)
        .div_ceil(sector)
        .saturating_mul(sector);
    let region = METADATA_REGION.max(need);
    let mut out: Vec<Range<u64>> = Vec::new();
    for &start in h.meta_offsets.iter().filter(|&&o| o != 0) {
        let range = start..start.saturating_add(region);
        if !out.contains(&range) {
            out.push(range);
        }
    }
    if h.header_len > 0 {
        out.push(h.header_off..h.header_off.saturating_add(h.header_len));
    }
    out
}

/// The decrypted volume, writable. Made by [`BitLocker::unlock_target`].
pub struct BitLockerTarget {
    raw: Arc<dyn BlockTarget>,
    /// The reader: the same mapping, used for reads and for the first half of
    /// a partial-sector write.
    read: BitLockerSource,
    /// The cipher the writes encrypt with.
    cipher: SectorCipher,
    /// How much the IV number grows from one sector to the next.
    iv_step: u64,
    reserved: Vec<Range<u64>>,
    /// Set by a write into a reserved range or a refused write: every later
    /// write fails. Also the lock that makes a read-modify-write of a sector
    /// atomic against another write.
    failed: Mutex<bool>,
}

impl BitLockerTarget {
    /// The byte ranges of the volume no write may touch.
    pub fn reserved(&self) -> &[Range<u64>] {
        &self.reserved
    }

    /// Where volume offset `at` is stored on the raw volume and where the
    /// run that stays contiguous ends (a volume offset).
    fn place(&self, at: u64) -> Option<(u64, u64)> {
        let r = &self.read;
        if at < r.header_len {
            Some((r.header_off.checked_add(at)?, r.header_len))
        } else if at < r.encrypted_len {
            Some((at, r.encrypted_len))
        } else {
            None
        }
    }

    /// The IV number of the sector stored at raw byte offset `raw_start`.
    fn iv_number(&self, raw_start: u64) -> u64 {
        let index = raw_start
            .checked_div(u64::from(self.read.sector_size))
            .unwrap_or(0);
        index.wrapping_mul(self.iv_step)
    }

    /// Encrypts `data` (whole sectors) as the sectors stored from `raw_start`.
    fn encrypt_run(&self, raw_start: u64, data: &mut [u8]) {
        let size = usize::try_from(self.read.sector_size).unwrap_or(512);
        let mut at = raw_start;
        for sector in data.chunks_exact_mut(size) {
            self.cipher.encrypt_sector(self.iv_number(at), sector);
            at = at.wrapping_add(u64::from(self.read.sector_size));
        }
    }

    /// Writes `data` at raw offset `raw` (inside the encrypted part).
    fn write_raw(&self, raw: u64, data: &[u8], bounce: &mut Vec<u8>) -> Result<()> {
        let oob = || Error::OutOfBounds {
            offset: raw,
            len: u64::try_from(data.len()).unwrap_or(u64::MAX),
            size: self.read.len,
        };
        let ss = u64::from(self.read.sector_size);
        let ss_len = usize::try_from(ss).map_err(|_| oob())?;
        let mut done = 0usize;
        while done < data.len() {
            let remaining = data.len().checked_sub(done).ok_or_else(oob)?;
            let at = raw
                .checked_add(u64::try_from(done).map_err(|_| oob())?)
                .ok_or_else(oob)?;
            let within = at.checked_rem(ss).ok_or_else(oob)?;
            if within == 0 && remaining >= ss_len {
                // Whole sectors: encrypt a copy and write it in one go.
                let run = remaining
                    .min(MAX_RUN)
                    .checked_div(ss_len)
                    .ok_or_else(oob)?
                    .checked_mul(ss_len)
                    .ok_or_else(oob)?;
                let end = done.checked_add(run).ok_or_else(oob)?;
                bounce.clear();
                bounce.extend_from_slice(data.get(done..end).ok_or_else(oob)?);
                self.encrypt_run(at, bounce);
                self.raw.write_at(at, bounce)?;
                done = end;
            } else {
                // A partial sector: read it (decrypted), change it, write it.
                let start = at.checked_sub(within).ok_or_else(oob)?;
                let skip = usize::try_from(within).map_err(|_| oob())?;
                let take = ss_len.checked_sub(skip).ok_or_else(oob)?.min(remaining);
                bounce.clear();
                bounce.resize(ss_len, 0);
                self.read.data.read_at(start, bounce)?;
                let end = done.checked_add(take).ok_or_else(oob)?;
                let to = skip.checked_add(take).ok_or_else(oob)?;
                bounce
                    .get_mut(skip..to)
                    .ok_or_else(oob)?
                    .copy_from_slice(data.get(done..end).ok_or_else(oob)?);
                self.encrypt_run(start, bounce);
                self.raw.write_at(start, bounce)?;
                done = end;
            }
        }
        Ok(())
    }
}

impl BlockSource for BitLockerTarget {
    fn len(&self) -> u64 {
        self.read.len
    }

    fn sector_size(&self) -> u32 {
        self.read.sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.read.read_at(offset, buf)
    }
}

impl BlockTarget for BitLockerTarget {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let len = self.read.len;
        check_range(offset, buf.len(), len)?;
        let oob = || Error::OutOfBounds {
            offset,
            len: u64::try_from(buf.len()).unwrap_or(u64::MAX),
            size: len,
        };
        if buf.is_empty() {
            return Ok(());
        }
        let total = u64::try_from(buf.len()).map_err(|_| oob())?;
        let end = offset.checked_add(total).ok_or_else(oob)?;
        let mut failed = self
            .failed
            .lock()
            .map_err(|_| refuse("the BitLocker writer failed earlier"))?;
        if *failed {
            return Err(refuse("the BitLocker writer failed earlier"));
        }
        // Refused whole, before the first byte is written.
        if self
            .reserved
            .iter()
            .any(|r| offset < r.end && r.start < end)
        {
            *failed = true;
            return Err(refuse(
                "a write reached space that BitLocker keeps for its own metadata",
            ));
        }
        let mut bounce: Vec<u8> = Vec::new();
        let mut at = offset;
        let mut done = 0usize;
        while at < end {
            let (raw, region_end) = self.place(at).ok_or_else(|| {
                *failed = true;
                refuse("a write reached the unencrypted part of the BitLocker volume")
            })?;
            let n = end.min(region_end).checked_sub(at).ok_or_else(oob)?;
            let n = usize::try_from(n).map_err(|_| oob())?;
            let stop = done.checked_add(n).ok_or_else(oob)?;
            self.write_raw(raw, buf.get(done..stop).ok_or_else(oob)?, &mut bounce)?;
            at = at
                .checked_add(u64::try_from(n).map_err(|_| oob())?)
                .ok_or_else(oob)?;
            done = stop;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        self.raw.flush()
    }
}
