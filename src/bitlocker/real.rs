// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Measurements on BitLocker volumes Windows made (Y3 F4). Needs the VHDs
//! `tools\y3\check-ntfs.ps1 -Make` writes; skipped (ignored) otherwise.
//! `Y3_F4_VHDS=<a.vhd;b.vhd> Y3_F4_PASSWORD=<pw> cargo test --lib real_ -- --ignored --nocapture`.

use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::block::{BlockSource, Slice};
use atlas_fs_core::io::file::FileSource;

use super::*;

/// The byte range (start, len) of the first BitLocker partition of a fixed
/// VHD with a GPT or an MBR: found by the `-FVE-FS-` boot sector.
fn partition_of(file: &FileSource) -> (u64, u64) {
    let size = file.len();
    let mut sector = [0u8; 512];
    let scan = size.min(64 << 20);
    let mut at = 0u64;
    while at < scan {
        file.read_at(at, &mut sector).expect("reads");
        if sector.get(3..11) == Some(&SIGNATURE[..]) {
            break;
        }
        at += 512;
    }
    assert!(at < scan, "no BitLocker boot sector in the first 64 MiB");
    // The GPT entry that starts there gives the length.
    let mut gpt = [0u8; 512];
    file.read_at(512, &mut gpt).expect("reads");
    assert_eq!(&gpt[..8], b"EFI PART", "a GPT disk");
    let entries_lba = le64(&gpt, 72).expect("entries lba");
    let count = u64::from(le32(&gpt, 80).expect("count"));
    let size = u64::from(le32(&gpt, 84).expect("size"));
    for i in 0..count {
        let mut e = vec![0u8; size as usize];
        file.read_at(entries_lba * 512 + i * size, &mut e)
            .expect("reads");
        let (first, last) = (le64(&e, 32).unwrap_or(0), le64(&e, 40).unwrap_or(0));
        if first * 512 == at && last >= first {
            return (at, (last - first + 1) * 512);
        }
    }
    panic!("no GPT entry starts at {at}");
}

fn vhds() -> Vec<String> {
    std::env::var("Y3_F4_VHDS")
        .map(|l| {
            l.split(';')
                .filter(|p| !p.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// The header fields of every Windows-made volume, and the decrypted first
/// sector: reading proven (or not) against Windows' own data.
#[test]
#[ignore = "needs Windows-made BitLocker VHDs: set Y3_F4_VHDS and Y3_F4_PASSWORD"]
#[allow(clippy::print_stdout)]
fn real_windows_volumes_unlock_and_show_ntfs() {
    let password = std::env::var("Y3_F4_PASSWORD").expect("Y3_F4_PASSWORD");
    for path in vhds() {
        let file = Arc::new(FileSource::open(Path::new(&path)).expect("opens"));
        let (start, len) = partition_of(&file);
        let part: Arc<dyn BlockSource> =
            Arc::new(Slice::new(file.clone(), start, len).expect("slice"));
        let volume = open(Arc::clone(&part)).expect("the metadata parses");
        let h = &volume.header;
        println!(
            "{path}: partition at {start} len {len}; method {} sector {} volume_len {} encrypted_len {} header_off {} header_len {} protectors {}",
            volume.method_name(),
            h.sector_size,
            h.volume_len,
            h.encrypted_len,
            h.header_off,
            h.header_len,
            h.protectors.len(),
        );
        let plain = volume.unlock_source(&password).expect("unlocks");
        let mut boot = [0u8; 512];
        plain.read_at(0, &mut boot).expect("reads sector 0");
        println!(
            "  decrypted sector 0: oem {:?} sectors-per-cluster {} total {} mft cluster {}",
            String::from_utf8_lossy(&boot[3..11]),
            boot[13],
            le64(&boot, 0x28).unwrap_or(0),
            le64(&boot, 0x30).unwrap_or(0),
        );
        assert_eq!(&boot[3..11], b"NTFS    ", "{path}: the NTFS boot sector");
        assert_eq!(&boot[510..512], &[0x55, 0xAA]);
    }
}

/// Prints what the header holds raw (before the reader's normalisation) and
/// dumps the decrypted volume to `Y3_F4_OUT` for the outside NTFS tools.
#[test]
#[ignore = "needs Windows-made BitLocker VHDs: set Y3_F4_VHDS, Y3_F4_PASSWORD and Y3_F4_OUT"]
#[allow(clippy::print_stdout)]
fn real_header_fields_and_decrypted_dump() {
    let password = std::env::var("Y3_F4_PASSWORD").expect("Y3_F4_PASSWORD");
    let out = std::env::var("Y3_F4_OUT").expect("Y3_F4_OUT");
    for path in vhds() {
        let file = Arc::new(FileSource::open(Path::new(&path)).expect("opens"));
        let (start, len) = partition_of(&file);
        let part: Arc<dyn BlockSource> =
            Arc::new(Slice::new(file.clone(), start, len).expect("slice"));
        let mut head = [0u8; 512];
        part.read_at(0, &mut head).expect("reads");
        let guid = guid_at(&head).expect("guid");
        println!(
            "{path}: boot sector: sectors {} spc {} reserved {} media {:#x} total16 {} total32 {} total64 {}",
            le16(&head, 11).unwrap(),
            head[13],
            le16(&head, 14).unwrap(),
            head[21],
            le16(&head, 19).unwrap(),
            le32(&head, 32).unwrap(),
            le64(&head, 40).unwrap()
        );
        for i in 0..3 {
            let off = le64(&head, guid + 16 + 8 * i).unwrap();
            let mut blk = vec![0u8; 8192];
            part.read_at(off, &mut blk).expect("block");
            let meta = le32(&blk, 64).unwrap() as usize;
            println!(
                "  block {i} at {off} (sector {}): size16 {} (x16 = {}) ver {} raw[12..16] {:02x?} encrypted(16) {} raw[24..28] {:02x?} header_sectors(28) {} offs {:?} header_off(56) {}; meta_size {meta} method {:#x}",
                off / 512,
                le16(&blk, 8).unwrap(),
                u32::from(le16(&blk, 8).unwrap()) * 16,
                le16(&blk, 10).unwrap(),
                &blk[12..16],
                le64(&blk, 16).unwrap(),
                &blk[24..28],
                le32(&blk, 28).unwrap(),
                [
                    le64(&blk, 32).unwrap(),
                    le64(&blk, 40).unwrap(),
                    le64(&blk, 48).unwrap()
                ],
                le64(&blk, 56).unwrap(),
                le16(&blk, 100).unwrap()
            );
            // Entry list: (size, type, value, version).
            let mut at = 64 + 48;
            let mut kinds = Vec::new();
            while at + 8 <= 64 + meta {
                let size = usize::from(le16(&blk, at).unwrap());
                if size < 8 {
                    break;
                }
                kinds.push((
                    size,
                    le16(&blk, at + 2).unwrap(),
                    le16(&blk, at + 4).unwrap(),
                ));
                at += size;
            }
            println!(
                "    entries (size,type,value): {kinds:?}; block+meta ends at {}",
                off + 64 + meta as u64
            );
            // How far the block's bytes run (the first all-zero 512 sector
            // after the metadata) is not the format's reserved size; report
            // the non-zero extent of the next 64 KiB.
            let mut tail = vec![0u8; 65536];
            if part.read_at(off, &mut tail).is_ok() {
                let last = tail.iter().rposition(|&b| b != 0).unwrap_or(0);
                println!(
                    "    last non-zero byte in the first 64 KiB from the block start: +{last}"
                );
            }
        }
        let volume = open(Arc::clone(&part)).expect("parses");
        let plain = volume.unlock_source(&password).expect("unlocks");
        let name = Path::new(&path)
            .file_stem()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let target = Path::new(&out).join(format!("{name}.ntfs.img"));
        let mut dump = std::fs::File::create(&target).expect("creates");
        let mut buf = vec![0u8; 1 << 20];
        let mut at = 0u64;
        while at < plain.len() {
            let n = usize::try_from((plain.len() - at).min(1 << 20)).unwrap();
            plain.read_at(at, &mut buf[..n]).expect("reads");
            std::io::Write::write_all(&mut dump, &buf[..n]).expect("writes");
            at += n as u64;
        }
        println!("  dumped to {}", target.display());
    }
}

/// The decisive test of the writer: on each Windows-made volume, read every
/// byte through the target, write it all back (but the reserved ranges) into
/// a copy and require the copy to equal the original ciphertext. CBC with the
/// offset IV and XTS are deterministic, so this holds exactly when the target
/// is the inverse of the reader on Windows' own bytes, relocated header
/// included. Also times the encrypting write (rule 5).
#[test]
#[ignore = "needs Windows-made BitLocker VHDs: set Y3_F4_VHDS and Y3_F4_PASSWORD"]
#[allow(clippy::print_stdout)]
fn real_windows_volumes_rewrite_to_the_same_ciphertext() {
    use atlas_fs_core::io::block::MemTarget;
    let password = std::env::var("Y3_F4_PASSWORD").expect("Y3_F4_PASSWORD");
    for path in vhds() {
        let file = Arc::new(FileSource::open(Path::new(&path)).expect("opens"));
        let (start, len) = partition_of(&file);
        let mut bytes = vec![0u8; usize::try_from(len).unwrap()];
        file.read_at(start, &mut bytes).expect("reads");
        let original = bytes.clone();
        let mem = Arc::new(MemTarget::new(bytes));
        let volume = open_writable(mem.clone()).expect("opens writable");
        volume
            .write_check()
            .expect("the Windows volume passes the write check");
        let reserved = volume.reserved_ranges();
        println!("{path}: reserved {reserved:?}");
        let target = volume.unlock_target(&password).expect("unlocks");
        let mut plain = vec![0u8; usize::try_from(target.len()).unwrap()];
        target.read_at(0, &mut plain).expect("reads");
        // The pieces between the reserved ranges, in order.
        let mut sorted = reserved.clone();
        sorted.sort_by_key(|r| r.start);
        let mut pieces = Vec::new();
        let mut at = 0u64;
        for r in &sorted {
            if r.start > at {
                pieces.push(at..r.start);
            }
            at = at.max(r.end);
        }
        pieces.push(at..target.len());
        let began = std::time::Instant::now();
        for p in &pieces {
            let (a, b) = (
                usize::try_from(p.start).unwrap(),
                usize::try_from(p.end).unwrap(),
            );
            target.write_at(p.start, &plain[a..b]).expect("writes");
        }
        let took = began.elapsed();
        let written: u64 = pieces.iter().map(|p| p.end - p.start).sum();
        assert!(mem.snapshot() == original, "{path}: the ciphertext changed");
        println!(
            "  rewrote {written} bytes in {took:?} ({:.0} MB/s), ciphertext identical",
            written as f64 / 1e6 / took.as_secs_f64()
        );
        // And a write into the reserved space is refused on the real layout.
        let first = reserved[0].start;
        assert!(target.write_at(first, &[0]).is_err());
    }
}

/// Makes the queue images of unit F4: a copy of each Windows-made BitLocker
/// base in `Y3_F4_QUEUE`, with the resident content of `secret.txt` changed
/// from `secret` to `SECRET` **through the encrypting target**, and an
/// `expect.json` that holds the new hash. Windows unlocks it, runs chkdsk
/// and hashes the file (`tools\y3\check-ntfs.ps1`). Never writes a base.
#[test]
#[ignore = "makes queue images: set Y3_F4_VHDS, Y3_F4_PASSWORD and Y3_F4_QUEUE"]
#[allow(clippy::print_stdout)]
fn real_make_queue_images() {
    use atlas_fs_core::io::block::WritableSlice;
    use atlas_fs_core::io::file::FileTarget;
    use sha2::{Digest, Sha256};
    let password = std::env::var("Y3_F4_PASSWORD").expect("Y3_F4_PASSWORD");
    let queue = std::path::PathBuf::from(std::env::var("Y3_F4_QUEUE").expect("Y3_F4_QUEUE"));
    for path in vhds() {
        let stem = Path::new(&path)
            .file_stem()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let name = format!("f4-{stem}");
        let copy = queue.join(format!("{name}.vhd"));
        assert!(
            !copy.exists(),
            "{} exists: a queue entry is never replaced",
            copy.display()
        );
        std::fs::copy(&path, &copy).expect("copies the base");
        let (start, len) = partition_of(&Arc::new(FileSource::open(&copy).expect("opens")));
        let disk: Arc<dyn atlas_fs_core::io::block::BlockTarget> =
            Arc::new(FileTarget::open(&copy).expect("opens for writing"));
        let part: Arc<dyn atlas_fs_core::io::block::BlockTarget> =
            Arc::new(WritableSlice::new(disk, start, len).expect("slice"));
        let volume = open_writable(part).expect("opens writable");
        let target = volume.unlock_target(&password).expect("unlocks");
        // Find the one resident copy of the file content.
        let mut found = Vec::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut at = 0u64;
        while at < target.len() {
            let n = usize::try_from((target.len() - at).min(1 << 20)).unwrap();
            // Overlap by 8 bytes so a match across two chunks is not missed.
            target.read_at(at, &mut buf[..n]).expect("reads");
            for (i, w) in buf[..n].windows(8).enumerate() {
                if w == b"secret\r\n" {
                    found.push(at + i as u64);
                }
            }
            at += n as u64;
            if at < target.len() {
                at -= 7;
            }
        }
        found.sort_unstable();
        found.dedup();
        assert_eq!(
            found.len(),
            1,
            "{name}: exactly one place holds the file: {found:?}"
        );
        target.write_at(found[0], b"SECRET\r\n").expect("writes");
        target.flush().expect("flushes");
        let mut back = [0u8; 8];
        target.read_at(found[0], &mut back).expect("reads back");
        assert_eq!(&back, b"SECRET\r\n");
        let hash: String = Sha256::digest(b"SECRET\r\n")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let json = format!(
            "{{\n  \"name\": \"{name}\",\n  \"unit\": \"F4\",\n  \"note\": \"{stem} from check-ntfs -Make; the resident content of secret.txt changed from 'secret' to 'SECRET' at volume offset {} through atlas-bitlocker's BitLockerTarget (sector read-modify-write, relocated header untouched)\",\n  \"password\": \"{password}\",\n  \"files\": [ {{ \"path\": \"secret.txt\", \"size\": 8, \"sha256\": \"{hash}\" }} ]\n}}\n",
            found[0]
        );
        std::fs::write(queue.join(format!("{name}.expect.json")), json).expect("writes expect");
        println!(
            "{name}: changed the file at volume offset {} (sha256 {hash})",
            found[0]
        );
    }
}
