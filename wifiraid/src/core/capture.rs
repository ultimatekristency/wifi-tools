//! Frame capture abstraction for feeding sniffed packets into attacks.
//!
//! The engine consumes frames through a [`CaptureSource`] so attacks like
//! handshake capture and the evil twin can react to real traffic. The concrete
//! source behind the trait (tshark / raw sockets) lands with the packet layer;
//! headless runs use [`NullCapture`] and tests script [`FakeCapture`].

use crate::core::error::CoreError;
use crate::model::Frame;

/// A source of decoded 802.11 frames for the engine to dispatch to attacks.
pub trait CaptureSource: Send {
    /// Begin capturing on `iface`, listening on `channel`.
    fn start(&mut self, iface: &str, channel: u8) -> Result<(), CoreError>;
    /// Drain the frames captured since the last poll.
    fn poll(&mut self) -> Result<Vec<Frame>, CoreError>;
    /// Stop capturing.
    fn stop(&mut self);
}

/// A capture source that never produces frames.
///
/// Used by headless runs and any path where the packet layer has not landed
/// yet; the engine treats it like a silent monitor.
pub struct NullCapture;

impl CaptureSource for NullCapture {
    fn start(&mut self, _iface: &str, _channel: u8) -> Result<(), CoreError> {
        Ok(())
    }

    fn poll(&mut self) -> Result<Vec<Frame>, CoreError> {
        Ok(Vec::new())
    }

    fn stop(&mut self) {}
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// A scripted capture source: returns a fixed script of frames on every
    /// poll and records its lifecycle calls.
    pub struct FakeCapture {
        /// The interface capture was started on.
        pub iface: Option<String>,
        /// The channel capture was started on.
        pub channel: Option<u8>,
        /// Frames returned by every poll.
        pub frames: Vec<Frame>,
        /// Whether stop was called.
        pub stopped: bool,
    }

    impl FakeCapture {
        /// A capture that replays the given frames forever.
        pub fn with_frames(frames: Vec<Frame>) -> Self {
            Self {
                iface: None,
                channel: None,
                frames,
                stopped: false,
            }
        }
    }

    impl CaptureSource for FakeCapture {
        fn start(&mut self, iface: &str, channel: u8) -> Result<(), CoreError> {
            self.iface = Some(iface.to_string());
            self.channel = Some(channel);
            Ok(())
        }

        fn poll(&mut self) -> Result<Vec<Frame>, CoreError> {
            Ok(self.frames.clone())
        }

        fn stop(&mut self) {
            self.stopped = true;
        }
    }
}
