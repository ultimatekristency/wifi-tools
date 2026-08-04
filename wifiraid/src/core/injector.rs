//! Frame injection abstraction for transmitting crafted frames.
//!
//! Attacks return frames to inject from [`crate::attacks::Attack::on_packet`]
//! and `on_tick`; the engine hands them to an [`Injector`] so the raw-socket
//! layer can transmit them. Headless runs use [`NullInjector`]; tests script
//! [`FakeInjector`].

use crate::core::error::CoreError;
use crate::model::Frame;

/// A transmitter for frames crafted by attacks.
pub trait Injector: Send {
    /// Transmit one frame.
    fn inject(&mut self, frame: &Frame) -> Result<(), CoreError>;
}

/// An injector that drops every frame.
///
/// Used by headless runs and any path where the raw-socket layer has not
/// landed yet.
pub struct NullInjector;

impl Injector for NullInjector {
    fn inject(&mut self, _frame: &Frame) -> Result<(), CoreError> {
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// A scripted injector that records every frame it transmits.
    pub struct FakeInjector {
        /// Every injected frame, guarded for shared inspection.
        pub frames: Arc<Mutex<Vec<Frame>>>,
    }

    impl Default for FakeInjector {
        fn default() -> Self {
            Self {
                frames: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl FakeInjector {
        /// A second handle to the same recorded frame list.
        pub fn shared(&self) -> Arc<Mutex<Vec<Frame>>> {
            self.frames.clone()
        }
    }

    impl Injector for FakeInjector {
        fn inject(&mut self, frame: &Frame) -> Result<(), CoreError> {
            self.frames.lock().unwrap().push(frame.clone());
            Ok(())
        }
    }
}
