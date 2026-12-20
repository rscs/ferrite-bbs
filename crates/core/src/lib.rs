//! Core types shared by every ferrite-bbs crate: callsigns, destination addresses,
//! bulletin IDs, and message types.
//!
//! This crate does no I/O.

pub mod address;
pub mod base64;
pub mod callsign;
pub mod message;

pub use address::{Address, AddressError, Classified, Classifier, Rule};
pub use callsign::{Callsign, CallsignError};
pub use message::{Bid, BidError, MessageType};
