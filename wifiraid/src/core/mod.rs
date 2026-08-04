//! Core engine module: pure logic plus platform traits.
//!
//! Everything that touches the OS (subprocesses, `iw`, files) lives behind a
//! [`platform::Platform`] trait so the rest of the engine stays unit-testable
//! without real WiFi hardware.

pub mod allocation;
pub mod capture;
pub mod engine;
pub mod error;
pub mod event;
pub mod injector;
pub mod packet;
pub mod platform;
pub mod scanner;
pub mod service;
pub mod session;
pub mod wpa;

pub use allocation::{AllocationProposal, Role};
pub use capture::{CaptureSource, NullCapture};
pub use engine::Engine;
pub use error::CoreError;
pub use event::{AttackKind, ControlEvent, EventBus, LogLevel, LogLine, StatusEvent};
pub use injector::{Injector, NullInjector};
pub use packet::decode_80211;
#[cfg(target_os = "linux")]
pub use packet::{MonitorCapture, SocketInjector};
pub use platform::{Capability, Interface, InterfaceMode, Platform, RealPlatform, ToolStatus};
pub use scanner::{AirodumpScan, ScanSource, parse_airodump_csv};
pub use service::{RealController, ServiceController, TwinRuntime};
pub use session::{Session, SessionError, SessionRecord, TimestampedRecord};
pub use wpa::{MicCipher, WpaHandshake, derive_pmk, derive_ptk};
