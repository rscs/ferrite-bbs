//! SMTP: the server for mail arriving here, and the client that sends queued
//! internet mail out.

pub mod client;
pub mod server;

pub use client::{Client, InternetSender};
pub use server::Server;

// Linked for its std critical-section implementation (see Cargo.toml).
use critical_section as _;
