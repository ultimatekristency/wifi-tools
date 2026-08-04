//! Structured session logging with JSON export.
//!
//! Every observable event of a run is appended to a [`Session`] as a typed,
//! timestamped [`SessionRecord`]. The session can be exported to JSON for
//! review or handoff to external tooling (see `docs/GOALS.md`, "Session
//! Logging & Tracking").

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::event::{AttackKind, LogLevel, StatusEvent};
use crate::core::platform::{Interface, ToolStatus};
use crate::model::{Network, Target};

/// Result type for session operations.
pub type Result<T> = std::result::Result<T, SessionError>;

/// Errors from recording or exporting a session.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// The session could not be serialized to JSON.
    #[error("failed to serialize session: {source}")]
    Serialize {
        /// The underlying serialization error.
        source: serde_json::Error,
    },
    /// A session file could not be written.
    #[error("failed to write session file {path}: {source}")]
    Write {
        /// Path that failed to write.
        path: PathBuf,
        /// Underlying I/O error.
        source: io::Error,
    },
}

/// A single structured event recorded during a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionRecord {
    /// The run began.
    SessionStarted {
        /// wifiraid version that produced the run.
        version: String,
    },
    /// A log line was emitted.
    Log {
        /// Severity of the line.
        level: LogLevel,
        /// Human-readable message.
        message: String,
    },
    /// An attack started.
    AttackStarted {
        /// Which attack.
        kind: AttackKind,
    },
    /// An attack stopped.
    AttackStopped {
        /// Which attack.
        kind: AttackKind,
    },
    /// An active scan began.
    ScanStarted,
    /// Fresh scan results.
    ScanUpdate {
        /// Networks in range.
        networks: Vec<Network>,
    },
    /// Interfaces were detected.
    InterfacesDetected {
        /// The detected interfaces.
        interfaces: Vec<Interface>,
    },
    /// Tool availability was probed.
    ToolStatus {
        /// Per-tool availability.
        statuses: Vec<ToolStatus>,
    },
    /// A target was locked on.
    TargetSelected {
        /// The selected target.
        target: Target,
    },
}

impl From<StatusEvent> for SessionRecord {
    fn from(event: StatusEvent) -> Self {
        match event {
            StatusEvent::InterfacesDetected { interfaces } => {
                Self::InterfacesDetected { interfaces }
            }
            StatusEvent::ToolStatus { statuses } => Self::ToolStatus { statuses },
            StatusEvent::ScanStarted => Self::ScanStarted,
            StatusEvent::ScanUpdate { networks } => Self::ScanUpdate { networks },
            StatusEvent::AttackStarted { kind } => Self::AttackStarted { kind },
            StatusEvent::AttackStopped { kind } => Self::AttackStopped { kind },
            StatusEvent::TargetSelected { target } => Self::TargetSelected { target },
            StatusEvent::Log { line } => Self::Log {
                level: line.level,
                message: line.message,
            },
        }
    }
}

/// A [`SessionRecord`] with its capture timestamp.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimestampedRecord {
    /// Milliseconds since the Unix epoch.
    pub ts_ms: u64,
    /// The recorded event.
    #[serde(flatten)]
    pub record: SessionRecord,
}

/// A complete run: an ordered, structured event history.
///
/// Records are appended in order; the session is immutable history once
/// finished. Export is always a full snapshot, never incremental.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    /// Unique session identifier.
    pub id: String,
    /// Milliseconds since the Unix epoch at start.
    pub started_ms: u64,
    /// Milliseconds since the Unix epoch at finish, if finished.
    pub ended_ms: Option<u64>,
    /// The ordered event history.
    pub records: Vec<TimestampedRecord>,
}

impl Session {
    /// Start a new session.
    pub fn start() -> Self {
        let started_ms = now_ms();
        let session = Self {
            id: format!("wifiraid-{started_ms}"),
            started_ms,
            ended_ms: None,
            records: Vec::new(),
        };
        let mut session = session;
        session.record(SessionRecord::SessionStarted {
            version: env!("CARGO_PKG_VERSION").to_string(),
        });
        session
    }

    /// Append a record with the current timestamp.
    pub fn record(&mut self, record: SessionRecord) {
        self.records.push(TimestampedRecord {
            ts_ms: now_ms(),
            record,
        });
    }

    /// Append the equivalent record for a status event.
    pub fn record_status(&mut self, event: StatusEvent) {
        self.record(SessionRecord::from(event));
    }

    /// Mark the session as finished, stamping the end time.
    pub fn finish(&mut self) {
        if self.ended_ms.is_none() {
            self.ended_ms = Some(now_ms());
        }
    }

    /// Whether the session has been finished.
    pub fn is_finished(&self) -> bool {
        self.ended_ms.is_some()
    }

    /// The recorded event history.
    pub fn records(&self) -> &[TimestampedRecord] {
        &self.records
    }

    /// Number of recorded events.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether no events have been recorded.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Serialize the session to pretty-printed JSON.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Serialize`] if serialization fails.
    pub fn export_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|source| SessionError::Serialize { source })
    }

    /// Write the session to a file, atomically (write-then-rename).
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Write`] if the file cannot be written.
    pub fn export_to_file(&self, path: &Path) -> Result<()> {
        let json = self.export_json()?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, json).map_err(|source| SessionError::Write {
            path: tmp.clone(),
            source,
        })?;
        std::fs::rename(&tmp, path).map_err(|source| SessionError::Write {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }
}

/// Milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::event::LogLine;
    use crate::model::Channel;

    #[test]
    fn starts_with_session_started_record() {
        let session = Session::start();
        assert!(session.id.starts_with("wifiraid-"));
        assert_eq!(session.len(), 1);
        assert!(!session.is_finished());
        assert!(matches!(
            session.records()[0].record,
            SessionRecord::SessionStarted { .. }
        ));
    }

    #[test]
    fn records_status_events_in_order() {
        let mut session = Session::start();
        session.record_status(StatusEvent::ScanStarted);
        session.record_status(StatusEvent::Log {
            line: LogLine::info("hello"),
        });
        session.finish();

        assert_eq!(session.len(), 3);
        assert!(session.is_finished());
        assert!(session.ended_ms.is_some());
        assert_eq!(session.records()[1].record, SessionRecord::ScanStarted);
    }

    #[test]
    fn finish_is_idempotent() {
        let mut session = Session::start();
        session.finish();
        let first = session.ended_ms;
        session.finish();
        assert_eq!(session.ended_ms, first);
    }

    #[test]
    fn json_roundtrip_preserves_history() {
        let mut session = Session::start();
        session.record_status(StatusEvent::ScanStarted);
        session.record_status(StatusEvent::Log {
            line: LogLine::success("handshake captured"),
        });
        session.record_status(StatusEvent::AttackStarted {
            kind: AttackKind::Deauth,
        });
        session.finish();

        let json = session.export_json().unwrap();
        let parsed: Session = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.id, session.id);
        assert_eq!(parsed.ended_ms, session.ended_ms);
        assert_eq!(parsed.records.len(), session.records.len());
        assert_eq!(parsed.records, session.records);
    }

    #[test]
    fn json_uses_typed_tag() {
        let mut session = Session::start();
        session.record_status(StatusEvent::ScanStarted);
        let json = session.export_json().unwrap();
        assert!(json.contains("\"type\": \"scan_started\""));
    }

    #[test]
    fn export_writes_parsable_file() {
        let mut session = Session::start();
        session.record_status(StatusEvent::ScanStarted);
        session.finish();

        let dir = std::env::temp_dir();
        let path = dir.join(format!("wifiraid-test-{}.json", now_ms()));
        session.export_to_file(&path).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let parsed: Session = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.records.len(), session.records.len());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn converts_log_lines_to_records() {
        let record = SessionRecord::from(StatusEvent::Log {
            line: LogLine::error("boom"),
        });
        assert_eq!(
            record,
            SessionRecord::Log {
                level: LogLevel::Error,
                message: "boom".into(),
            }
        );
    }

    #[test]
    fn target_selected_records_target() {
        let target = Target::new("iPhone", Channel(6), "A2:DB:22:AF:08:A0".parse().unwrap());
        let record = SessionRecord::from(StatusEvent::TargetSelected {
            target: target.clone(),
        });
        assert_eq!(record, SessionRecord::TargetSelected { target });
    }
}
