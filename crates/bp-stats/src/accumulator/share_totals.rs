// SPDX-License-Identifier: AGPL-3.0-or-later

//! Lifetime share totals per address and per worker, plus the rejected
//! difficulty and the best share per worker. The address total flushes to its
//! own table.

use parking_lot::Mutex;
use std::collections::HashMap;

use bp_common::AddressId;

use crate::buffer::{BufferRecord, NumberDeltaBuffer, RecordDeltaBuffer};

use super::share_max;

/// Composite key on `worker_shares_entity`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkerKey {
    pub address: AddressId,
    pub client_name: String,
}

/// What one worker adds to its `worker_shares_entity` row.
#[derive(Default, Clone, Debug, PartialEq)]
pub struct WorkerTotalsRecord {
    pub shares: f64,
    pub rejected_shares: f64,
    /// Highest single accepted share difficulty. A maximum, not a sum: merged
    /// with `max`, and with `GREATEST` in the database.
    pub best_difficulty: f64,
}

impl BufferRecord for WorkerTotalsRecord {
    fn add_assign(&mut self, rhs: &Self) {
        self.shares += rhs.shares;
        self.rejected_shares += rhs.rejected_shares;
        self.best_difficulty = self.best_difficulty.max(rhs.best_difficulty);
    }
}

pub type WorkerTotalsSnapshot = HashMap<WorkerKey, WorkerTotalsRecord>;
pub type AddressTotalsSnapshot = HashMap<AddressId, f64>;

pub struct ShareTotalsAccumulator {
    address: Mutex<NumberDeltaBuffer<AddressId>>,
    worker: Mutex<RecordDeltaBuffer<WorkerKey, WorkerTotalsRecord>>,
}

impl Default for ShareTotalsAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl ShareTotalsAccumulator {
    pub fn new() -> Self {
        Self {
            address: Mutex::new(NumberDeltaBuffer::new()),
            worker: Mutex::new(RecordDeltaBuffer::new()),
        }
    }

    // ─── Hot path ────────────────────────────────────────────────────

    /// One accepted share: its credited `diff` onto its address and its
    /// worker, the difficulty it solved onto the worker's best.
    pub fn add(
        &self,
        address: AddressId,
        client_name: String,
        diff: f64,
        submission_difficulty: f64,
    ) {
        self.address.lock().add(address.clone(), diff);
        self.worker.lock().add(
            WorkerKey {
                address,
                client_name,
            },
            &WorkerTotalsRecord {
                shares: diff,
                best_difficulty: share_max(submission_difficulty),
                ..Default::default()
            },
        );
    }

    /// Rejected difficulty of one share, added to the worker's lifetime total.
    pub fn add_worker_rejected(&self, key: WorkerKey, diff: f64) {
        self.worker.lock().add(
            key,
            &WorkerTotalsRecord {
                rejected_shares: diff,
                ..Default::default()
            },
        );
    }

    // ─── Coordinator take / restore ─────────────────────────────────

    pub fn take_addresses(&self) -> AddressTotalsSnapshot {
        self.address.lock().take()
    }

    pub fn restore_addresses(&self, snapshot: AddressTotalsSnapshot) {
        self.address.lock().restore(snapshot);
    }

    pub fn take_workers(&self) -> WorkerTotalsSnapshot {
        self.worker.lock().take()
    }

    pub fn restore_workers(&self, snapshot: WorkerTotalsSnapshot) {
        self.worker.lock().restore(snapshot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> AddressId {
        AddressId::new(s.to_string()).expect("valid test address")
    }

    fn worker_key(addr: &str, client: &str) -> WorkerKey {
        WorkerKey {
            address: a(addr),
            client_name: client.to_string(),
        }
    }

    fn worker_shares(snap: &WorkerTotalsSnapshot, addr: &str, client: &str) -> Option<f64> {
        snap.get(&worker_key(addr, client)).map(|r| r.shares)
    }

    #[test]
    fn convenience_add_fans_to_both_buffers() {
        let acc = ShareTotalsAccumulator::new();
        acc.add(a("bc1qalice"), "w1".into(), 100.0, 100.0);
        let addrs = acc.take_addresses();
        let workers = acc.take_workers();
        assert_eq!(addrs.get(&a("bc1qalice")), Some(&100.0));
        assert_eq!(worker_shares(&workers, "bc1qalice", "w1"), Some(100.0));
    }

    #[test]
    fn distinct_workers_under_same_address_stay_separate() {
        let acc = ShareTotalsAccumulator::new();
        acc.add(a("bc1qalice"), "w1".into(), 100.0, 100.0);
        acc.add(a("bc1qalice"), "w2".into(), 50.0, 50.0);
        let workers = acc.take_workers();
        assert_eq!(workers.len(), 2);
        let addrs = acc.take_addresses();
        // Address total sums across workers.
        assert_eq!(addrs.get(&a("bc1qalice")), Some(&150.0));
    }

    #[test]
    fn take_empties_and_restore_adds_onto_writes_made_during_the_flush() {
        let acc = ShareTotalsAccumulator::new();
        acc.add(a("bc1qalice"), "w1".into(), 100.0, 100.0);
        let addr_snap = acc.take_addresses();
        let worker_snap = acc.take_workers();
        assert!(acc.take_addresses().is_empty(), "take empties");
        // A write during the flush, which then fails.
        acc.add(a("bc1qalice"), "w1".into(), 10.0, 10.0);
        acc.restore_addresses(addr_snap);
        acc.restore_workers(worker_snap);
        assert_eq!(acc.take_addresses().get(&a("bc1qalice")), Some(&110.0));
        assert_eq!(
            worker_shares(&acc.take_workers(), "bc1qalice", "w1"),
            Some(110.0)
        );
    }

    /// The best is the solved difficulty, a maximum through adds and a
    /// restore, while both share totals sum in the same record.
    #[test]
    fn a_workers_best_is_a_maximum_next_to_the_sums() {
        let acc = ShareTotalsAccumulator::new();
        acc.add(a("bc1qalice"), "w1".into(), 10.0, 900.0);
        acc.add(a("bc1qalice"), "w1".into(), 10.0, 300.0);
        acc.add_worker_rejected(worker_key("bc1qalice", "w1"), 5.0);
        let snap = acc.take_workers(); // the flush fails
        acc.add(a("bc1qalice"), "w1".into(), 10.0, 400.0);
        acc.restore_workers(snap);
        assert_eq!(
            acc.take_workers().get(&worker_key("bc1qalice", "w1")),
            Some(&WorkerTotalsRecord {
                shares: 30.0,
                rejected_shares: 5.0,
                best_difficulty: 900.0,
            })
        );
    }
}
