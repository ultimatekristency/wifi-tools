//! Real packet layer: AF_PACKET raw-socket capture and injection.
//!
//! This is the concrete implementation behind [`CaptureSource`] and
//! [`Injector`]. It binds a Linux `AF_PACKET` socket to a monitor interface,
//! decodes radiotap + 802.11 headers into [`Frame`]s, and transmits crafted
//! frames back out. All of it requires a real adapter in monitor mode and
//! `CAP_NET_RAW`, so the raw-socket types are exercised by the live tests
//! (`WIFIRAID_LIVE=1`) while the pure decoding helpers are unit-tested here.
//!
//! ```text
//! radio  -> radiotap -> 802.11 -> Frame    (capture)
//! Frame  -> 802.11  -> raw     -> AF_PACKET socket  (injection)
//! ```

use std::io;
use std::sync::Arc;

#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use crate::core::error::CoreError;
use crate::core::platform::Platform;
use crate::model::{Frame, MacAddress};

use super::capture::CaptureSource;
use super::injector::Injector;

/// Radiotap `it_version` is always zero; a nonzero first byte means the frame
/// is not radiotap-capped and starts with the 802.11 header directly.
const RADIOTAP_VERSION: u8 = 0;

/// IEEE 802.11 frame-control bits (little-endian, byte 1 of the header).
const FC_MASK_SUBTYPE: u16 = 0x00F0;

/// Strip a leading radiotap header, returning the raw 802.11 frame.
///
/// If the buffer does not look like radiotap (or is too short to carry one),
/// the input is returned unchanged so frames already beginning with the
/// 802.11 header pass through.
pub fn strip_radiotap(raw: &[u8]) -> &[u8] {
    if raw.len() >= 4 && raw[0] == RADIOTAP_VERSION {
        let header_len = u16::from_le_bytes([raw[2], raw[3]]) as usize;
        if header_len >= 4 && raw.len() >= header_len {
            return &raw[header_len..];
        }
    }
    raw
}

/// Decode a raw 802.11 frame (radiotap stripped) into [`Frame`] fields.
///
/// Returns `None` for buffers too short to hold a MAC header. The three
/// addresses are read straight from the header (they are the transmitter,
/// receiver, and BSSID depending on To-DS/From-DS), and the frame subtype is
/// extracted from the frame-control field.
pub fn decode_80211(data: &[u8]) -> Option<(MacAddress, MacAddress, MacAddress, u8)> {
    if data.len() < 24 {
        return None;
    }
    let fc = u16::from_le_bytes([data[0], data[1]]);
    let subtype = ((fc & FC_MASK_SUBTYPE) >> 4) as u8;
    let addr1 = MacAddress(data[4..10].try_into().ok()?);
    let addr2 = MacAddress(data[10..16].try_into().ok()?);
    let addr3 = MacAddress(data[16..22].try_into().ok()?);
    Some((addr1, addr2, addr3, subtype))
}

/// A [`CaptureSource`] that reads decoded 802.11 frames off a real monitor
/// interface over an `AF_PACKET` socket.
///
/// Putting the interface into monitor mode and tuning its channel happens
/// through the injected [`Platform`], keeping the OS calls mockable.
#[cfg(target_os = "linux")]
pub struct MonitorCapture {
    platform: Arc<dyn Platform>,
    fd: Option<OwnedFd>,
    iface: Option<String>,
    ifindex: u32,
}

#[cfg(target_os = "linux")]
impl MonitorCapture {
    /// Create a capture backed by `platform` for monitor/channel control.
    pub fn new(platform: Arc<dyn Platform>) -> Self {
        Self {
            platform,
            fd: None,
            iface: None,
            ifindex: 0,
        }
    }

    /// Open the socket once `start` has been called.
    fn open(&mut self, iface: &str) -> Result<(), CoreError> {
        let ifindex = if_nametoindex(iface)?;
        let fd = create_packet_socket()?;
        bind_packet_socket(&fd, ifindex)?;
        set_nonblocking(&fd)?;
        self.fd = Some(fd);
        self.ifindex = ifindex;
        self.iface = Some(iface.to_string());
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl CaptureSource for MonitorCapture {
    fn start(&mut self, iface: &str, channel: u8) -> Result<(), CoreError> {
        self.platform.set_monitor(iface, true)?;
        self.platform.set_channel(iface, channel)?;
        self.open(iface)
    }

    fn poll(&mut self) -> Result<Vec<Frame>, CoreError> {
        let Some(fd) = &self.fd else {
            return Ok(Vec::new());
        };
        let mut raw = vec![0u8; 65536];
        let mut frames = Vec::new();
        loop {
            let received = match unsafe { recv_packet(fd.as_raw_fd(), &mut raw) } {
                Ok(n) => n,
                // Monitor radios are flaky: the link is administratively "up"
                // but has no carrier (DORMANT/NO-CARRIER is normal), and the
                // driver may briefly drop the device (sk_err latches ENETDOWN).
                // Treat those like an empty poll round instead of a hard error.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                            | io::ErrorKind::NetworkDown
                            | io::ErrorKind::NotConnected
                            | io::ErrorKind::HostUnreachable
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(e.into()),
            };
            if let Some(frame) = decode_packet(&raw[..received]) {
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    fn stop(&mut self) {
        if let Some(iface) = self.iface.take() {
            let _ = self.platform.set_monitor(&iface, false);
        }
        self.fd = None;
    }
}

/// An [`Injector`] that transmits frames over an `AF_PACKET` socket bound to a
/// monitor interface.
#[cfg(target_os = "linux")]
pub struct SocketInjector {
    fd: OwnedFd,
    ifindex: u32,
}

#[cfg(target_os = "linux")]
impl SocketInjector {
    /// Bind an injector to `iface`, which must already be in monitor mode.
    pub fn new(iface: &str) -> Result<Self, CoreError> {
        let ifindex = if_nametoindex(iface)?;
        let fd = create_packet_socket()?;
        set_nonblocking(&fd)?;
        Ok(Self { fd, ifindex })
    }
}

#[cfg(target_os = "linux")]
impl Injector for SocketInjector {
    fn inject(&mut self, frame: &Frame) -> Result<(), CoreError> {
        send_packet(self.fd.as_raw_fd(), self.ifindex, &frame.raw)
    }
}

#[cfg(target_os = "linux")]
/// Resolve an interface name to its kernel index.
fn if_nametoindex(name: &str) -> Result<u32, CoreError> {
    let cname = std::ffi::CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL"))?;
    // SAFETY: `if_nametoindex` only reads the NUL-terminated `cname` pointer.
    let idx = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no such interface: {name}"),
        )
        .into());
    }
    Ok(idx)
}

#[cfg(target_os = "linux")]
/// Open a non-blocking `AF_PACKET` socket promiscuously capturing all Ethertypes.
fn create_packet_socket() -> Result<OwnedFd, CoreError> {
    // SAFETY: standard socket(2) call; EINVAL/EAFNOSUPPORT surfaces as an error.
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            (libc::ETH_P_ALL as u16).to_be() as i32,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: `fd` is a fresh, owned socket descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
/// Bind the socket to a specific interface so we only receive frames heard on it.
fn bind_packet_socket(fd: &OwnedFd, ifindex: u32) -> Result<(), CoreError> {
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    addr.sll_ifindex = ifindex as i32;
    // SAFETY: `addr` is a valid sockaddr_ll pointing into a buffer of its size.
    let result = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn set_nonblocking(fd: &OwnedFd) -> Result<(), CoreError> {
    // SAFETY: fcntl with F_GETFL/F_SETFL on a valid descriptor.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fcntl with F_SETFL on a valid descriptor.
    let result = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
    if result != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
/// Receive one packet into `buf`, returning the number of bytes read.
///
/// # Safety
///
/// `buf` must be a valid writable slice of at least the returned length.
unsafe fn recv_packet(fd: i32, buf: &mut [u8]) -> io::Result<usize> {
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

#[cfg(target_os = "linux")]
/// Transmit one frame to the interface, returning the bytes written.
fn send_packet(fd: i32, ifindex: u32, data: &[u8]) -> Result<(), CoreError> {
    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    addr.sll_ifindex = ifindex as i32;
    // SAFETY: `addr` is a valid sockaddr_ll of the correct size.
    let sent = unsafe {
        libc::sendto(
            fd,
            data.as_ptr() as *const libc::c_void,
            data.len(),
            0,
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

/// Decode a raw captured buffer (radiotap + 802.11) into a [`Frame`].
fn decode_packet(raw: &[u8]) -> Option<Frame> {
    let body = strip_radiotap(raw);
    let (addr1, addr2, addr3, subtype) = decode_80211(body)?;
    Some(Frame {
        raw: body.to_vec(),
        addr1: Some(addr1),
        addr2: Some(addr2),
        addr3: Some(addr3),
        subtype: Some(subtype),
        channel: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw_80211(
        fc: u16,
        addr1: [u8; 6],
        addr2: [u8; 6],
        addr3: [u8; 6],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&fc.to_le_bytes());
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(&addr1);
        raw.extend_from_slice(&addr2);
        raw.extend_from_slice(&addr3);
        raw.extend_from_slice(&[0, 0]);
        raw.extend_from_slice(payload);
        raw
    }

    #[test]
    fn radiotap_header_is_stripped() {
        let mut raw = vec![0u8; 8];
        raw[0] = 0;
        raw[1] = 0;
        raw[2] = 8;
        raw[3] = 0;
        let inner = raw_80211(
            0x0008,
            [0xff; 6],
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            &[0xde, 0xad],
        );
        raw.extend_from_slice(&inner);
        assert_eq!(strip_radiotap(&raw), inner.as_slice());
    }

    #[test]
    fn non_radiotap_passes_through() {
        let inner = raw_80211(
            0x0008,
            [0xff; 6],
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            &[],
        );
        assert_eq!(strip_radiotap(&inner), inner.as_slice());
    }

    #[test]
    fn decodes_deauth_subtype_and_addresses() {
        let raw = raw_80211(
            0x00c0,
            [0xff; 6],
            [0xa2, 0xdb, 0x22, 0xaf, 0x08, 0xa0],
            [0xa2, 0xdb, 0x22, 0xaf, 0x08, 0xa0],
            &[0x07, 0x00],
        );
        let decoded = decode_packet(&raw).expect("valid frame");
        assert_eq!(decoded.subtype, Some(12));
        assert_eq!(decoded.addr2, Some("A2:DB:22:AF:08:A0".parse().unwrap()));
        assert_eq!(decoded.addr3, Some("A2:DB:22:AF:08:A0".parse().unwrap()));
        assert_eq!(decoded.raw.len(), raw.len());
    }

    #[test]
    fn short_buffers_are_rejected() {
        assert!(decode_packet(&[0u8; 10]).is_none());
        assert!(decode_80211(&[0u8; 23]).is_none());
    }
}
