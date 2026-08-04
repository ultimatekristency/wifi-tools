//! # wifiraid
//!
//! A TUI-based Wi-Fi security testing framework.
//!
//! The crate follows a "fat library, thin CLI" layout: all logic lives here in
//! the library crate so it is testable from integration tests; the binary in
//! `src/main.rs` is a thin entry point.
//!
//! ## Module layout
//!
//! - [`model`]: shared domain types (Mac, Channel, Signal, Network, Target...)
//! - [`config`]: application configuration (wifiraid.toml)
//! - [`core`]: engine logic (error, event bus, session) and platform traits
//! - [`attacks`]: pluggable attack modules behind an `Attack` trait
//! - `ui`: ratatui-based terminal interface
//! - `portal`: captive portal HTTP server (axum), later phase

pub mod attacks;
pub mod config;
pub mod core;
pub mod model;
pub mod portal;

use std::path::Path;

use anyhow::Result;

/// Top-level application entry point.
///
/// Loads configuration, boots the engine on real hardware, lets interface
/// detection and tool reporting flow through, then quits cleanly and writes
/// the session log to `wifiraid-session.json`.
///
/// Scanning and attacks are triggered over the event bus by a UI; with no UI
/// yet, the headless run stays passive so it never touches the airwaves.
///
/// # Errors
///
/// Returns an error if configuration cannot be loaded, the runtime cannot be
/// created, or the session log cannot be written.
pub fn run() -> Result<()> {
    let config = if Path::new("wifiraid.toml").exists() {
        config::Config::load(Path::new("wifiraid.toml"))?
    } else {
        config::Config::default()
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let session = runtime.block_on(drive_headless(config))?;

    let json = session.export_json()?;
    std::fs::write("wifiraid-session.json", json)?;
    Ok(())
}

/// Run one short headless engine pass and return the recorded session.
async fn drive_headless(config: config::Config) -> Result<core::Session> {
    let (bus, control_rx, status_rx) = core::EventBus::new();
    let (forward_tx, _forward_rx) = tokio::sync::mpsc::channel(core::event::EVENT_BUS_CAPACITY);
    let engine = core::Engine::new(
        config,
        Box::new(core::RealPlatform),
        Box::new(core::AirodumpScan::new(
            std::env::temp_dir().join("wifiraid-scan"),
        )),
        Box::new(core::NullCapture),
        Box::new(core::NullInjector),
        bus.status_tx(),
        control_rx,
        status_rx,
        forward_tx,
    );
    let handle = tokio::spawn(engine.run());

    // Let startup detection and tool reporting flow through, then quit.
    tokio::time::sleep(std::time::Duration::from_millis(750)).await;
    let _ = bus.send_control(core::ControlEvent::Quit).await;
    handle.await?
}
