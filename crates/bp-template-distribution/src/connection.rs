// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which bitcoin-core connection a template came from. The node numbers its
//! templates per connection, from zero, and forgets them when it ends, while
//! miners keep hashing them. Ids are therefore tagged with the connection
//! before they leave this crate, so an old one is never taken for the template
//! that carries its number now.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use crate::message::TemplateUpdate;

/// Bits of an id below the connection tag.
const NODE_ID_BITS: u32 = 40;

/// One connection of a worker, counted from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Connection(u32);

impl Connection {
    pub(crate) const FIRST: Self = Self(1);

    pub(crate) fn next(self) -> Self {
        Self(self.0 + 1)
    }

    /// The pool's id for the node's `node_id` on this connection.
    fn tag(self, node_id: u64) -> u64 {
        (u64::from(self.0) << NODE_ID_BITS) | node_id
    }

    /// The node's id behind the pool's `template_id`; `None` when it was
    /// issued on another connection.
    pub(crate) fn node_id(self, template_id: u64) -> Option<u64> {
        (template_id >> NODE_ID_BITS == u64::from(self.0))
            .then_some(template_id & ((1 << NODE_ID_BITS) - 1))
    }

    /// `update` as the node sent it, with the pool's id.
    pub(crate) fn tagged(self, mut update: TemplateUpdate) -> TemplateUpdate {
        let id = match &mut update {
            TemplateUpdate::NewTemplate(t) => &mut t.template_id,
            TemplateUpdate::SetNewPrevHash(p) => &mut p.template_id,
            TemplateUpdate::RequestTransactionDataSuccess(s) => &mut s.template_id,
            TemplateUpdate::RequestTransactionDataError(e) => &mut e.template_id,
        };
        *id = self.tag(*id);
        update
    }
}

/// The connection that is up right now, shared by the worker and its handle.
#[derive(Clone, Debug, Default)]
pub(crate) struct LiveConnection(Arc<AtomicU32>);

impl LiveConnection {
    pub(crate) fn up(&self, connection: Connection) {
        self.0.store(connection.0, Ordering::Release);
    }

    pub(crate) fn down(&self) {
        self.0.store(0, Ordering::Release);
    }

    pub(crate) fn is_up(&self) -> bool {
        self.0.load(Ordering::Acquire) != 0
    }

    /// Whether the live connection issued `template_id`.
    pub(crate) fn issued(&self, template_id: u64) -> bool {
        match self.0.load(Ordering::Acquire) {
            0 => false,
            live => Connection(live).node_id(template_id).is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_belongs_to_the_connection_that_issued_it() {
        let first = Connection::FIRST;
        let second = first.next();
        assert_ne!(
            first.tag(5),
            second.tag(5),
            "the node counts from zero again"
        );
        assert_eq!(second.node_id(second.tag(5)), Some(5));
        assert_eq!(second.node_id(first.tag(5)), None);
    }

    #[test]
    fn only_the_live_connections_templates_can_be_submitted() {
        let first = Connection::FIRST;
        let live = LiveConnection::default();
        assert!(!live.issued(first.tag(0)), "nothing is up yet");
        live.up(first);
        assert!(live.issued(first.tag(0)));
        live.down();
        assert!(!live.issued(first.tag(0)), "the node is away");
        live.up(first.next());
        assert!(
            !live.issued(first.tag(0)),
            "a template of before the restart"
        );
        assert!(live.issued(first.next().tag(0)));
    }
}
