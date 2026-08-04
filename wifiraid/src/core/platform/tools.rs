//! External tool detection and subprocess helpers.
//!
//! wifiraid orchestrates battle-tested system tools (`iw`, `airmon-ng`,
//! `airodump-ng`, ...) rather than reimplementing them. This module locates
//! them on the system and runs them, failing with typed [`CoreError`]s so the
//! UI can degrade gracefully when a tool is missing.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::core::error::CoreError;

/// The tools wifiraid depends on, each expected on `PATH` (or `sbin`).
pub const REQUIRED_TOOLS: &[&str] = &[
    "iw",
    "airmon-ng",
    "airodump-ng",
    "aireplay-ng",
    "hostapd",
    "dnsmasq",
    "iptables",
];

/// Availability of a single required tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStatus {
    /// Tool name.
    pub name: String,
    /// Whether it was found on the system.
    pub available: bool,
    /// Resolved path when found.
    pub path: Option<PathBuf>,
}

/// Probe every required tool and report availability.
pub fn required_tool_status() -> Vec<ToolStatus> {
    REQUIRED_TOOLS
        .iter()
        .copied()
        .map(|name| {
            let path = find_in_path(name);
            ToolStatus {
                name: name.to_string(),
                available: path.is_some(),
                path,
            }
        })
        .collect()
}

/// Locate a tool, or return [`CoreError::ToolMissing`].
///
/// # Errors
///
/// Returns [`CoreError::ToolMissing`] when the tool is not found.
pub fn check_tool(name: &'static str) -> Result<PathBuf, CoreError> {
    find_in_path(name).ok_or(CoreError::ToolMissing { tool: name })
}

/// Run a tool with args and capture stdout.
///
/// The tool name must be a static literal; callers control the argument list.
///
/// # Errors
///
/// Returns [`CoreError::ToolMissing`] if the tool is not installed and
/// [`CoreError::ToolFailed`] if it exits non-zero.
pub(crate) fn run_cmd(tool: &'static str, args: &[&str]) -> Result<String, CoreError> {
    let output = Command::new(tool).args(args).output().map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            CoreError::ToolMissing { tool }
        } else {
            CoreError::Io(e)
        }
    })?;
    if !output.status.success() {
        return Err(CoreError::ToolFailed {
            tool,
            status: output.status,
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Locate an executable by scanning `PATH` plus the standard `sbin` dirs.
fn find_in_path(name: &str) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.extend([
        PathBuf::from("/usr/sbin"),
        PathBuf::from("/sbin"),
        PathBuf::from("/usr/local/sbin"),
    ]);
    for dir in dirs {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Whether `path` is a regular file with any execute bit set.
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    path.is_file()
        && std::fs::metadata(path)
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_tools_are_stable() {
        let statuses = required_tool_status();
        assert_eq!(statuses.len(), REQUIRED_TOOLS.len());
        for status in &statuses {
            assert_eq!(status.available, status.path.is_some());
        }
    }

    #[test]
    fn check_tool_finds_installed_tool() {
        assert!(check_tool("sh").is_ok());
    }

    #[test]
    fn check_tool_reports_missing() {
        let err = check_tool("wifiraid-definitely-not-a-real-tool-xyz").unwrap_err();
        assert!(matches!(err, CoreError::ToolMissing { .. }));
    }

    #[test]
    fn run_cmd_captures_stdout() {
        let out = run_cmd("sh", &["-c", "printf hi"]).unwrap();
        assert_eq!(out, "hi");
    }

    #[test]
    fn run_cmd_reports_failure_status() {
        let err = run_cmd("sh", &["-c", "exit 3"]).unwrap_err();
        match err {
            CoreError::ToolFailed { tool, status } => {
                assert_eq!(tool, "sh");
                assert_eq!(status.code(), Some(3));
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
