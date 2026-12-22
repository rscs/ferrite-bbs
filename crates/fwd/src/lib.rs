//! BBS forwarding: the SID exchange, MBL/RLI ASCII forwarding and FBB B1
//! compressed forwarding in both directions, R: lines, and the BID, loop, and
//! age checks.
//!
//! Runs over any mailbox `Terminal`. B1 needs a binary-clean one (a NET/ROM
//! circuit); elsewhere the SID offers ASCII only.

pub mod fbb;
pub mod lzhuf;
pub mod proto;
pub mod rline;
pub mod sessions;
pub mod sid;

pub use proto::{Forwarder, Proposal, Summary};
pub use sessions::{InSession, Sessions};
pub use sid::Sid;
