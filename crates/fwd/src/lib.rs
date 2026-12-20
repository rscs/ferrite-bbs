//! BBS forwarding: the SID exchange, MBL/RLI ASCII forwarding in both
//! directions, R: lines, and the BID, loop, and age checks.
//!
//! Runs over any mailbox `Terminal`, so the same code serves a telnet
//! connection now and a NET/ROM circuit later.

pub mod lzhuf;
pub mod proto;
pub mod rline;
pub mod sid;

pub use proto::{Forwarder, Proposal, Summary};
pub use sid::Sid;
