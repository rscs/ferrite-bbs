//! The BBS mailbox, independent of how the user is connected.
//!
//! - [`session`]: login and the command interpreter
//! - [`deliver`]: posting a message (routing, filing, forward queue, BID)
//! - [`terminal`]: the line connection a session runs over

pub mod access;
pub mod auth;
mod chat;
pub mod deliver;
pub mod paging;
pub mod session;
pub mod terminal;
pub mod totp;
pub mod wp;

pub use deliver::{Filed, Post, PostError, PostRules, Posted, post, post_all};
pub use session::{Context, Ended, Identity, NodeInfo, SID, SID_B1, run};
pub use terminal::Terminal;
