// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fuzzes writing through an unlocked BitLocker volume (`BitLockerTarget`).
//!
//! The input is a write script and then the whole source (`atlas_bitlocker::write_fuzz`). The volume is
//! opened writable with a small key stretch and unlocked with the seeds' password; every write is checked:
//! refused past the end, refused whole (and every later write too) in reserved space, read back as written
//! otherwise, through the target and through a fresh reader over the medium at the end. The file system
//! writers above (FAT, exFAT) are fuzzed in their own crates.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = atlas_bitlocker::write_fuzz::run(data);
});
