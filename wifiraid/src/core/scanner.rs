//! Active scan orchestration: `airodump-ng` CSV into typed network records.
//!
//! wifiraid does not reimplement sniffing. Instead the scanner shells out to
//! `airodump-ng` running on a monitor-mode interface and parses its CSV output
//! into [`Network`] records. The subprocess is hidden behind the [`ScanSource`]
//! trait so the engine can drive a scripted fake in tests; the real CSV parser
//! is a pure function unit-tested against the exact format `airodump-ng` emits.

use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use crate::core::error::CoreError;
use crate::core::platform::check_tool;
use crate::model::{Channel, Encryption, MacAddress, Network, Signal};

/// Where the engine gets scan results. Injectable so tests never spawn a real
/// capture process.
pub trait ScanSource: Send {
    /// Begin scanning on `iface`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ToolMissing`] if `airodump-ng` is absent and
    /// [`CoreError::Io`] if the capture directory or process cannot be
    /// created.
    fn start(&mut self, iface: &str) -> Result<(), CoreError>;

    /// The latest parsed networks. Empty while the first CSV has not been
    /// written yet.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Io`] if the capture file cannot be read.
    fn poll_networks(&self) -> Result<Vec<Network>, CoreError>;

    /// Stop scanning and release the subprocess.
    fn stop(&mut self);
}

/// The real [`ScanSource`]: runs `airodump-ng` writing CSV into a directory.
pub struct AirodumpScan {
    capture_dir: PathBuf,
    child: Option<Child>,
}

impl AirodumpScan {
    /// A scanner that writes capture files under `capture_dir`.
    pub fn new(capture_dir: PathBuf) -> Self {
        Self {
            capture_dir,
            child: None,
        }
    }
}

impl ScanSource for AirodumpScan {
    fn start(&mut self, iface: &str) -> Result<(), CoreError> {
        self.stop();
        check_tool("airodump-ng")?;
        fs::create_dir_all(&self.capture_dir)?;
        let prefix = self.capture_dir.join(format!("scan-{iface}"));
        let child = Command::new("airodump-ng")
            .arg(iface)
            .arg("--write")
            .arg(&prefix)
            .arg("--write-format")
            .arg("csv")
            .arg("--update")
            .arg("1")
            .arg("--beacons")
            .stdin(Stdio::null())
            .spawn()?;
        self.child = Some(child);
        Ok(())
    }

    fn poll_networks(&self) -> Result<Vec<Network>, CoreError> {
        let Some(csv_path) = self.latest_csv() else {
            return Ok(Vec::new());
        };
        let text = fs::read_to_string(csv_path)?;
        Ok(parse_airodump_csv(&text))
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl AirodumpScan {
    /// The newest `scan-*.csv` in the capture directory, if any.
    fn latest_csv(&self) -> Option<PathBuf> {
        fs::read_dir(&self.capture_dir)
            .ok()?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension().is_some_and(|ext| ext == "csv")
                    && path
                        .file_stem()
                        .is_some_and(|stem| stem.to_string_lossy().starts_with("scan-"))
            })
            .max_by_key(|path| fs::metadata(path).and_then(|meta| meta.modified()).ok())
    }
}

/// Which section of the airodump CSV file is being read.
#[derive(Clone, Copy)]
enum Section {
    /// Access points.
    Ap,
    /// Clients/stations.
    Station,
}

/// Parse `airodump-ng -01.csv` text into network records.
///
/// Tolerant by design: malformed rows are skipped, so a file caught mid-refresh
/// never aborts a scan. Client counts are derived from the station section.
pub fn parse_airodump_csv(csv: &str) -> Vec<Network> {
    let mut networks = Vec::new();
    let mut stations: Vec<(Option<MacAddress>, MacAddress)> = Vec::new();
    let mut section = None;

    for raw in csv.lines() {
        let line = raw.trim();
        if line.is_empty() {
            // airodump separates each section header from its rows with a
            // blank line, so a blank line must not reset the current section.
            continue;
        }
        if line.starts_with("BSSID,") {
            section = Some(Section::Ap);
            continue;
        }
        if line.starts_with("Station MAC,") {
            section = Some(Section::Station);
            continue;
        }
        match section {
            Some(Section::Ap) => {
                if let Some(network) = parse_ap_row(line) {
                    networks.push(network);
                }
            }
            Some(Section::Station) => {
                if let Some(record) = parse_station_row(line) {
                    stations.push(record);
                }
            }
            None => {}
        }
    }

    for network in &mut networks {
        network.client_count = stations
            .iter()
            .filter(|(bssid, _)| *bssid == Some(network.bssid))
            .count();
    }
    networks
}

/// Parse one access-point row of the airodump CSV.
fn parse_ap_row(line: &str) -> Option<Network> {
    let fields: Vec<&str> = line.split(',').collect();
    if fields.len() < 14 {
        return None;
    }
    let bssid: MacAddress = fields[0].trim().parse().ok()?;
    Some(Network {
        bssid,
        ssid: fields[13].trim().to_string(),
        channel: Channel(fields[3].trim().parse().unwrap_or(0)),
        encryption: encryption_from_privacy(fields[5].trim()),
        signal: Signal(fields[8].trim().parse().unwrap_or(0)),
        client_count: 0,
    })
}

/// Parse one station row into `(associated bssid, station mac)`.
fn parse_station_row(line: &str) -> Option<(Option<MacAddress>, MacAddress)> {
    let fields: Vec<&str> = line.split(',').collect();
    if fields.len() < 6 {
        return None;
    }
    let station: MacAddress = fields[0].trim().parse().ok()?;
    let bssid = match fields[5].trim() {
        "" | "(not associated)" => None,
        mac => mac.parse().ok(),
    };
    Some((bssid, station))
}

/// Map an airodump "Privacy" column value onto the [`Encryption`] model.
fn encryption_from_privacy(privacy: &str) -> Encryption {
    let upper = privacy.to_uppercase();
    if upper.contains("OPN") {
        Encryption::Open
    } else if upper.contains("WEP") {
        Encryption::Wep
    } else if upper.contains("WPA3") {
        Encryption::Wpa3
    } else if upper.contains("WPA2") {
        Encryption::Wpa2
    } else if upper.contains("WPA") {
        Encryption::Wpa
    } else {
        Encryption::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A captured `-01.csv` shape exercising every column we parse, with a
    /// hidden network and one AP that has two associated clients.
    const FIXTURE: &str = "\
BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key

00:11:22:33:44:55, 2026-08-03 10:00:00, 2026-08-03 10:00:05, 6,  54, WPA2, CCMP TKIP, PSK, -45, 120, 0, 192.168.0.1, 9, HomeWiFi, WPA2
66:77:88:99:aa:bb, 2026-08-03 10:00:01, 2026-08-03 10:00:04, 11, 270, WPA3, CCMP, SAE, -61, 40, 0, , 9, CoffeeShop, WPA3
cc:dd:ee:ff:00:11, 2026-08-03 10:00:02, 2026-08-03 10:00:06, 1,  54, OPN, , , 0, 5, 0, , 0, , 

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs

aa:bb:cc:dd:ee:ff, 2026-08-03 10:00:03, 2026-08-03 10:00:05, -52, 200, 00:11:22:33:44:55, HomeWiFi
11:22:33:44:55:66, 2026-08-03 10:00:03, 2026-08-03 10:00:05, -63, 10, 00:11:22:33:44:55, HomeWiFi
77:66:55:44:33:22, 2026-08-03 10:00:03, 2026-08-03 10:00:05, -70, 3, (not associated), 
";

    #[test]
    fn parses_networks_with_clients() {
        let networks = parse_airodump_csv(FIXTURE);
        assert_eq!(networks.len(), 3);

        let home = &networks[0];
        assert_eq!(home.bssid, "00:11:22:33:44:55".parse().unwrap());
        assert_eq!(home.ssid, "HomeWiFi");
        assert_eq!(home.channel, Channel(6));
        assert_eq!(home.encryption, Encryption::Wpa2);
        assert_eq!(home.signal, Signal(-45));
        assert_eq!(home.client_count, 2);

        let coffee = &networks[1];
        assert_eq!(coffee.encryption, Encryption::Wpa3);
        assert_eq!(coffee.signal, Signal(-61));
        assert_eq!(coffee.client_count, 0);

        let hidden = &networks[2];
        assert!(hidden.ssid.is_empty());
        assert_eq!(hidden.encryption, Encryption::Open);
        assert_eq!(hidden.channel, Channel(1));
        assert_eq!(hidden.client_count, 0);
    }

    #[test]
    fn empty_input_yields_no_networks() {
        assert!(parse_airodump_csv("").is_empty());
    }

    #[test]
    fn header_only_yields_no_networks() {
        assert!(parse_airodump_csv("BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n").is_empty());
    }

    #[test]
    fn malformed_rows_are_skipped() {
        let csv = "\
BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key

not a mac, truncated
00:11:22:33:44:55, 2026-08-03 10:00:00, 2026-08-03 10:00:05, 6,  54, WPA2, CCMP TKIP, PSK, -45, 120, 0, 192.168.0.1, 9, HomeWiFi, WPA2
";
        let networks = parse_airodump_csv(csv);
        assert_eq!(networks.len(), 1);
        assert_eq!(networks[0].ssid, "HomeWiFi");
    }

    #[test]
    fn privacy_column_maps_to_encryption() {
        assert_eq!(encryption_from_privacy("OPN"), Encryption::Open);
        assert_eq!(encryption_from_privacy("WEP"), Encryption::Wep);
        assert_eq!(encryption_from_privacy("WPA2"), Encryption::Wpa2);
        assert_eq!(encryption_from_privacy("WPA3"), Encryption::Wpa3);
        assert_eq!(encryption_from_privacy("WPA"), Encryption::Wpa);
        assert_eq!(encryption_from_privacy("Mystery"), Encryption::Unknown);
    }
}
