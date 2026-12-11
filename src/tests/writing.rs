// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Writing through BitLocker: the target against the synthetic volume. The
//! reader that checks every write is a second, fresh `unlock_source` over the
//! bytes the target left on the medium.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{ALL_METHODS, FAST, Source, open, put, read_all, volume};
use crate::bitlocker::{self, BitLocker};
use crate::bitlocker_image::{
    self as img, HEADER_LEN, HEADER_OFF, META_OFFSETS, PASSWORD, Spec, VOLUME_LEN, recovery_text,
};
use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemTarget};

/// The synthetic volume's reserved bytes, as the writer computes them: the
/// three 64 KiB metadata regions (4,096 bytes apart here, so they run
/// together) and the stored header copy inside them.
const RESERVED_START: usize = META_OFFSETS[0];
const RESERVED_END: usize = META_OFFSETS[2] + 65_536;

struct Writable {
    mem: Arc<MemTarget>,
    target: Arc<dyn BlockTarget>,
    /// What the volume should read as: the plain volume with every write
    /// applied (the metadata blocks decrypt to noise and are not compared).
    model: Vec<u8>,
}

fn writable(spec: &Spec) -> Writable {
    let built = img::build(spec);
    let mem = Arc::new(MemTarget::new(built.image));
    let volume = bitlocker::open_writable_with_limits(mem.clone(), FAST).unwrap();
    let target = volume.unlock_target(PASSWORD).unwrap();
    Writable {
        mem,
        target,
        model: built.plain,
    }
}

impl Writable {
    fn write(&mut self, offset: usize, bytes: &[u8]) {
        self.target.write_at(offset as u64, bytes).unwrap();
        self.model[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    /// The target reads the model, and so does a fresh reader over the
    /// bytes on the medium.
    fn verify(&self) {
        let mut own = vec![0u8; VOLUME_LEN];
        self.target.read_at(0, &mut own).unwrap();
        let fresh = open(self.mem.snapshot())
            .unwrap()
            .unlock_source(PASSWORD)
            .unwrap();
        for got in [own, read_all(&fresh)] {
            assert!(got[..RESERVED_START] == self.model[..RESERVED_START]);
            assert!(got[RESERVED_END..] == self.model[RESERVED_END..]);
        }
    }
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(7).wrapping_add(seed))
        .collect()
}

#[test]
fn writes_read_back_in_every_cipher_through_a_fresh_reader() {
    for method in ALL_METHODS {
        let mut w = writable(&Spec::new(method));
        // Aligned, one byte, a sector edge, across the header copy's end
        // (8192), inside the first sectors, and a long run past the blocks.
        w.write(0, &pattern(512, 1));
        w.write(513, &pattern(1, 2));
        w.write(1000, &pattern(24, 3));
        w.write(HEADER_LEN - 3, &pattern(9, 4));
        w.write(HEADER_LEN, &pattern(4096, 5));
        w.write(RESERVED_END, &pattern(VOLUME_LEN - RESERVED_END, 6));
        w.write(RESERVED_END + 1, &pattern(70, 7));
        w.verify();
        // Sectors that no write touched are the bytes they were: the
        // metadata blocks (the first sectors' writes land in the header copy).
        let before = img::build(&Spec::new(method)).image;
        let after = w.mem.snapshot();
        assert!(before[12_288..HEADER_OFF] == after[12_288..HEADER_OFF]);
        let copy_end = HEADER_OFF + HEADER_LEN;
        assert!(before[copy_end..RESERVED_END] == after[copy_end..RESERVED_END]);
        assert!(before[HEADER_OFF..copy_end] != after[HEADER_OFF..copy_end]);
    }
}

#[test]
fn a_volume_with_4096_byte_sectors_is_written_by_read_modify_write() {
    for method in [img::METHOD_XTS256, img::METHOD_CBC128] {
        let mut spec = Spec::new(method);
        spec.sector = 4096;
        let mut w = writable(&spec);
        w.write(0, &pattern(4096, 1));
        w.write(4097, &pattern(5, 2));
        w.write(8000, &pattern(400, 3));
        w.write(RESERVED_END + 4090, &pattern(20, 4));
        w.verify();
    }
}

#[test]
fn rewriting_what_the_reader_returns_leaves_the_medium_unchanged() {
    // CBC with the offset IV and XTS are deterministic: the target is the
    // exact inverse of the reader when decrypt-then-encrypt is the identity.
    for method in ALL_METHODS {
        let built = img::build(&Spec::new(method));
        let mem = Arc::new(MemTarget::new(built.image.clone()));
        let volume = bitlocker::open_writable_with_limits(mem.clone(), FAST).unwrap();
        let target = volume.unlock_target(PASSWORD).unwrap();
        let mut got = vec![0u8; VOLUME_LEN];
        target.read_at(0, &mut got).unwrap();
        target.write_at(0, &got[..RESERVED_START]).unwrap();
        target
            .write_at(RESERVED_END as u64, &got[RESERVED_END..])
            .unwrap();
        assert!(mem.snapshot() == built.image, "{method:#x}");
    }
}

#[test]
fn a_write_into_reserved_space_is_refused_whole_and_fails_the_writer() {
    // Header copy (in volume terms), each metadata block, and the edges.
    for (offset, len) in [
        (HEADER_OFF, 512),
        (HEADER_OFF + HEADER_LEN - 1, 1),
        (META_OFFSETS[0], 1),
        (META_OFFSETS[1] + 100, 4),
        (META_OFFSETS[2] + 65_536 - 1, 1),
        (RESERVED_START - 10, 20),
        (RESERVED_END - 10, 20),
        (0, RESERVED_START + 1),
        (0, VOLUME_LEN),
    ] {
        let w = writable(&Spec::new(img::METHOD_XTS128));
        let before = w.mem.snapshot();
        let e = w
            .target
            .write_at(offset as u64, &pattern(len, 9))
            .unwrap_err();
        assert!(matches!(e, Error::ReadOnly { .. }), "{offset}+{len}: {e}");
        assert!(w.mem.snapshot() == before, "{offset}+{len} wrote something");
        // The writer is failed: even a harmless write is refused now.
        assert!(matches!(
            w.target.write_at(0, &[1]).unwrap_err(),
            Error::ReadOnly { .. }
        ));
        assert!(w.mem.snapshot() == before);
    }
}

#[test]
fn writes_just_outside_the_reserved_ranges_are_allowed() {
    let mut w = writable(&Spec::new(img::METHOD_CBC256));
    w.write(RESERVED_START - 1, &[0xAB]);
    w.write(RESERVED_END, &[0xCD]);
    w.write(RESERVED_START - 512, &pattern(512, 5));
    w.verify();
}

#[test]
fn an_empty_write_and_an_out_of_range_write() {
    let w = writable(&Spec::new(img::METHOD_XTS128));
    let before = w.mem.snapshot();
    w.target.write_at(RESERVED_START as u64 + 5, &[]).unwrap();
    w.target.write_at(VOLUME_LEN as u64, &[]).unwrap();
    assert!(w.target.write_at(VOLUME_LEN as u64, &[1]).is_err());
    assert!(w.target.write_at(VOLUME_LEN as u64 - 1, &[1, 2]).is_err());
    assert!(w.target.write_at(u64::MAX, &[1]).is_err());
    assert!(w.mem.snapshot() == before);
    // An out-of-range write is not a reserved-space write: still writable.
    w.target.write_at(0, &[1]).unwrap();
}

#[test]
fn the_write_check_refuses_what_is_not_fully_encrypted() {
    let refused = |spec: &Spec| {
        let built = img::build(spec);
        let mem = Arc::new(MemTarget::new(built.image));
        let v = bitlocker::open_writable_with_limits(mem, FAST).unwrap();
        assert!(matches!(v.write_check(), Err(Error::ReadOnly { .. })));
        assert!(matches!(
            v.unlock_target(PASSWORD).err().unwrap(),
            Error::ReadOnly { .. }
        ));
        // Reading it is still fine.
        assert!(v.unlock_source(PASSWORD).is_ok());
    };
    let mut half = Spec::new(img::METHOD_XTS128);
    half.encrypted_len = 65_536;
    refused(&half);
    for state in [0u16, 1, 2, 3, 5, 0x8004] {
        let mut s = Spec::new(img::METHOD_CBC128);
        s.state = state;
        refused(&s);
    }
    // Opened for reading only.
    let (v, _) = volume(&Spec::new(img::METHOD_XTS128));
    assert!(matches!(v.write_check(), Err(Error::ReadOnly { .. })));
    // A good one passes.
    let built = img::build(&Spec::new(img::METHOD_XTS128));
    let v =
        bitlocker::open_writable_with_limits(Arc::new(MemTarget::new(built.image)), FAST).unwrap();
    v.write_check().unwrap();
}

#[test]
fn a_wrong_secret_gives_no_target() {
    let built = img::build(&Spec::new(img::METHOD_XTS128));
    let v: BitLocker =
        bitlocker::open_writable_with_limits(Arc::new(MemTarget::new(built.image)), FAST).unwrap();
    assert!(matches!(
        v.unlock_target("not the password").err().unwrap(),
        Error::WrongPassword
    ));
    // The recovery password opens it too.
    v.unlock_target(&recovery_text()).unwrap();
}

#[test]
fn hostile_metadata_offsets_refuse_the_write_check() {
    // Each block header names the offsets: put one past the end of the
    // volume, one off the sector grid, and the header copy too close to the
    // start or too close to the end.
    for (field_at, value) in [
        (32 + 16, VOLUME_LEN as u64 - 100),
        (32, 12_289u64),
        (56, 100),
        (56, VOLUME_LEN as u64 - 512),
    ] {
        let built = img::build(&Spec::new(img::METHOD_XTS128));
        let mut image = built.image;
        for o in META_OFFSETS {
            put(&mut image, o + field_at, &value.to_le_bytes());
        }
        let mem = Arc::new(MemTarget::new(image));
        // The metadata still has to open for the check to be reached.
        let Ok(v) = bitlocker::open_writable_with_limits(mem, FAST) else {
            continue;
        };
        assert!(
            matches!(v.write_check(), Err(Error::ReadOnly { .. })),
            "{field_at}={value}"
        );
    }
}

/// Found by the `bitlocker_write` fuzz target: a header that names no
/// relocated sectors put the volume's first sector on BitLocker's own boot
/// sector, and the first write there ended the volume. Refused now.
#[test]
fn a_volume_with_no_copy_of_its_first_sectors_refuses_the_write_check() {
    let built = img::build(&Spec::new(img::METHOD_XTS128));
    let mut image = built.image;
    for o in META_OFFSETS {
        put(&mut image, o + 28, &0u32.to_le_bytes());
    }
    let mem = Arc::new(MemTarget::new(image));
    let v = bitlocker::open_writable_with_limits(mem, FAST).unwrap();
    assert!(v.unlock_source(PASSWORD).is_ok());
    assert!(matches!(v.write_check(), Err(Error::ReadOnly { .. })));
    assert!(v.unlock_target(PASSWORD).is_err());
}

/// A header that does not say its sector size (To Go on exFAT) is parsed as
/// 512 until the key shows 4096: the ranges the writer keeps come from the
/// size found at unlock, so the whole stored copy of the first sectors is
/// kept, not an eighth of it.
#[test]
fn an_unsaid_sector_size_keeps_the_whole_header_copy() {
    let mut spec = Spec::new(img::METHOD_XTS128);
    spec.sector = 4096;
    let mut image = img::build(&spec).image;
    image[11..13].fill(0);
    let v = bitlocker::open_writable_with_limits(Arc::new(MemTarget::new(image)), FAST).unwrap();
    let copy = HEADER_OFF as u64..(HEADER_OFF + HEADER_LEN) as u64;
    assert!(!v.reserved_ranges().contains(&copy));
    let (_, kept) = v.unlock_target_with_ranges(PASSWORD).unwrap();
    assert!(kept.contains(&copy), "{kept:?}");
}

#[test]
fn eight_writers_in_one_sector_all_land() {
    let w = writable(&Spec::new(img::METHOD_XTS128));
    let target = w.target.clone();
    std::thread::scope(|s| {
        for t in 0..8usize {
            let target = target.clone();
            s.spawn(move || {
                for round in 0..50usize {
                    // 8 threads, one byte each, all in the sector at 1024.
                    target
                        .write_at(1024 + t as u64, &[(round as u8).wrapping_add(t as u8)])
                        .unwrap();
                }
            });
        }
    });
    let mut got = [0u8; 8];
    target.read_at(1024, &mut got).unwrap();
    for (t, b) in got.iter().enumerate() {
        assert_eq!(*b, 49u8.wrapping_add(t as u8), "thread {t}");
    }
}

/// A target whose writes fail once `ok` writes have gone through.
struct Flaky {
    inner: Arc<MemTarget>,
    ok: AtomicUsize,
}

impl BlockSource for Flaky {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn sector_size(&self) -> u32 {
        self.inner.sector_size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.inner.read_at(offset, buf)
    }
}

impl BlockTarget for Flaky {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let left = self
            .ok
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        if left.is_err() {
            return Err(Error::ReadOnly {
                reason: "the test medium fails".into(),
            });
        }
        self.inner.write_at(offset, buf)
    }
    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }
}

#[test]
fn a_failing_medium_gives_an_error_not_a_panic_or_a_failed_writer() {
    let built = img::build(&Spec::new(img::METHOD_XTS128));
    let flaky = Arc::new(Flaky {
        inner: Arc::new(MemTarget::new(built.image)),
        ok: AtomicUsize::new(1),
    });
    let v = bitlocker::open_writable_with_limits(flaky.clone(), FAST).unwrap();
    let t = v.unlock_target(PASSWORD).unwrap();
    t.write_at(0, &[1]).unwrap();
    assert!(t.write_at(512, &[1]).is_err());
    // The medium came back: an I/O error does not poison the writer.
    flaky.ok.store(1, Ordering::SeqCst);
    t.write_at(1024, &[2]).unwrap();
}

#[test]
fn the_target_is_also_a_block_source_of_the_whole_volume() {
    let w = writable(&Spec::new(img::METHOD_XTS128));
    let source: Source = w.target.clone();
    assert_eq!(source.len(), VOLUME_LEN as u64);
    w.target.flush().unwrap();
}

#[test]
fn a_write_cut_after_n_medium_writes_leaves_every_sector_old_or_new() {
    // One volume write that spans the stored header copy (volume bytes below
    // 8192) and the encrypted body, unaligned at both ends: 1 + 2 medium
    // writes, plus a read-modify-write per ragged end. Cut after every count.
    let (offset, len) = (7_000usize, 2_700usize);
    for method in ALL_METHODS {
        for cut in 0..8usize {
            let built = img::build(&Spec::new(method));
            let flaky = Arc::new(Flaky {
                inner: Arc::new(MemTarget::new(built.image.clone())),
                ok: AtomicUsize::new(cut),
            });
            let v = bitlocker::open_writable_with_limits(flaky.clone(), FAST).unwrap();
            let t = v.unlock_target(PASSWORD).unwrap();
            let new = pattern(len, 0x5A);
            let done = t.write_at(offset as u64, &new).is_ok();
            let mut snapshot = vec![0u8; flaky.inner.len() as usize];
            flaky.inner.read_at(0, &mut snapshot).unwrap();
            let fresh = open(snapshot).unwrap().unlock_source(PASSWORD).unwrap();
            let got = read_all(&fresh);
            let mut want_new = built.plain.clone();
            want_new[offset..offset + len].copy_from_slice(&new);
            for sector in 0..RESERVED_START / 512 {
                let r = sector * 512..sector * 512 + 512;
                assert!(
                    got[r.clone()] == built.plain[r.clone()] || got[r.clone()] == want_new[r],
                    "{method:#x} cut {cut}: sector {sector} is neither old nor new"
                );
            }
            if done {
                assert!(
                    got[offset..offset + len] == new[..],
                    "{method:#x} cut {cut}"
                );
            }
        }
    }
}
