//! Core types shared by every ferrite-bbs crate: callsigns, destination addresses,
//! bulletin IDs, message types, [`Live`] values for configuration that reloads,
//! and counted places for connections ([`admission`]).
//!
//! This crate does no I/O.

pub mod address;
pub mod admission;
pub mod base64;
pub mod callsign;
pub mod live;
pub mod message;
pub mod trouble;

pub use address::{Address, AddressError, Classified, Classifier, Rule};
pub use callsign::{Callsign, CallsignError};
pub use live::Live;
pub use message::{Bid, BidError, MessageType};
