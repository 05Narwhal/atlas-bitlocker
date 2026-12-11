// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fuzzes opening a BitLocker volume and unlocking it.
//!
//! The input is the whole source. It is opened with a small key stretch (8 rounds instead of 0x100000: a
//! real volume does not unlock this way, but the seeds are built for it, so the unlock path is reached,
//! including the sector size a BitLocker To Go header that does not say it is read with). A volume that
//! unlocks is read at a few offsets. Errors are fine; a panic, a hang or a huge allocation is the bug.

#![no_main]

use std::sync::Arc;

use atlas_bitlocker::bitlocker::{self, Limits};
use atlas_fs_core::io::block::{BlockSource, MemSource};
use libfuzzer_sys::fuzz_target;

const PASSWORD: &str = "atlas-test";
const LIMITS: Limits = Limits { stretch_rounds: 8 };

fuzz_target!(|data: &[u8]| {
    let source: Arc<dyn BlockSource> = Arc::new(MemSource::new(data));
    let Ok(volume) = bitlocker::open_with_limits(source, LIMITS) else {
        return;
    };
    let _ = volume.method_name();
    let _ = volume.unlock_source("not the password");
    let Ok(plain) = volume.unlock_source(PASSWORD) else {
        return;
    };
    let len = plain.len();
    let mut buf = vec![0u8; 8192];
    for offset in [0, 1, 511, 4095, 4096, 8191, len / 2, len.saturating_sub(100), len] {
        let take = usize::try_from(len.saturating_sub(offset)).map_or(buf.len(), |n| n.min(buf.len()));
        let _ = plain.read_at(offset, &mut buf[..take]);
    }
    let _ = plain.read_at(len, &mut buf[..1]);
    let _ = plain.read_at(u64::MAX, &mut buf[..1]);
});
