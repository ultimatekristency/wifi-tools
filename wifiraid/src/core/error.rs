//! Typed errors for the core engine.
//!
//! Core logic never panics on expected failures; every fallible operation
//! returns a [`CoreError`] that keeps its cause in the chain.

use std::io;
use std::process::ExitStatus;

/// Errors produced by the core engine and the platform layer.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// A required external tool is not installed or not on `PATH`.
    #[error("required tool '{tool}' is not available; install it via your package manager")]
    ToolMissing {
        /// Name of the missing tool.
        tool: &'static str,
    },
    /// An external tool ran but exited with a non-zero status.
    #[error("tool '{tool}' failed with status {status}")]
    ToolFailed {
        /// Name of the tool that failed.
        tool: &'static str,
        /// Non-zero exit status observed.
        status: ExitStatus,
    },
    /// I/O failure from a subprocess or the filesystem.
    #[error(transparent)]
    Io(#[from] io::Error),
}
