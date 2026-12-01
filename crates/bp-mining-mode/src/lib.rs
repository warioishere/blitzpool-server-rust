// SPDX-License-Identifier: AGPL-3.0-or-later

//! [`MiningModeResult`], what a mode resolution hands around. The resolution
//! itself lives with its I/O: the bin's session persistence and `bp-api`'s
//! `mode` module.

mod result;

pub use result::{GroupMissing, MiningModeResult};
