//! Domain types shared across the application.
//!
//! Every layer (core engine, attacks, UI, portal) speaks the same typed
//! language defined here. Types are the vocabulary; no raw strings.

mod frame;
mod mac;
mod network;
mod target;
mod types;

pub use frame::Frame;
pub use mac::{MacAddress, MacParseError};
pub use network::{Client, Network};
pub use target::{Target, TargetId};
pub use types::{Channel, Encryption, Signal};
