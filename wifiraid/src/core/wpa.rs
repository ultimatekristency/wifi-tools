//! WPA/WPA2 handshake verification.
//!
//! Given a captured 4-way handshake and a candidate password, this module
//! decides whether the password is the real one by recomputing the
//! Pairwise Master Key and the EAPOL Message Integrity Code. It implements
//! the "verify against handshake" portal mode: one password, one check, no
//! dictionary.
//!
//! The pipeline (IEEE 802.11i):
//!
//! ```text
//! PMK = PBKDF2-HMAC-SHA1(password, ssid, 4096, 32)
//! PTK = PRF-512(PMK, "Pairwise key expansion",
//!               min(AP_MAC, Client_MAC) || max(...) ||
//!               min(ANonce, SNonce)      || max(...))
//! KCK = PTK[0..16]
//! MIC = HMAC-SHA1-128(KCK, frame)     (WPA / TKIP)
//!     = AES-CMAC-128(KCK, frame)      (WPA2 / CCMP)
//! ```
//!
//! The stored MIC comes from a captured EAPOL frame whose MIC field has been
//! zeroed; a candidate password is correct iff its computed MIC matches.
//!
//! The module also parses sniffed EAPOL-Key frames ([`parse_eapol_key`]) and
//! assembles a Message 1 + Message 2 pair into a verifiable handshake
//! ([`extract_handshake`]), so a captured exchange feeds the portal verifier
//! end to end.

use aes::Aes128;
use cipher::BlockEncrypt;
use cipher::generic_array::GenericArray;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use subtle::ConstantTimeEq;

use crate::model::{Frame, MacAddress};

/// The MIC algorithm the target network uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MicCipher {
    /// WPA / TKIP: MIC is HMAC-SHA1-128.
    Tkip,
    /// WPA2 / CCMP: MIC is AES-CMAC-128.
    Ccmp,
}

/// A captured WPA/WPA2 4-way handshake ready for password checking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WpaHandshake {
    /// Network SSID (needed for PMK derivation).
    ssid: String,
    /// Access point MAC address.
    ap_mac: MacAddress,
    /// Client (station) MAC address.
    client_mac: MacAddress,
    /// AP nonce (32 bytes).
    anonce: [u8; 32],
    /// Client nonce (32 bytes).
    snonce: [u8; 32],
    /// The EAPOL frame body with the MIC field zeroed, over which the MIC is
    /// computed.
    eapol_frame: Vec<u8>,
    /// The captured MIC from the frame.
    mic: [u8; 16],
    /// Which MIC algorithm applies.
    cipher: MicCipher,
}

impl WpaHandshake {
    /// Build a handshake record.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ssid: String,
        ap_mac: MacAddress,
        client_mac: MacAddress,
        anonce: [u8; 32],
        snonce: [u8; 32],
        eapol_frame: Vec<u8>,
        mic: [u8; 16],
        cipher: MicCipher,
    ) -> Self {
        Self {
            ssid,
            ap_mac,
            client_mac,
            anonce,
            snonce,
            eapol_frame,
            mic,
            cipher,
        }
    }

    /// Whether `password` is the real network password for this handshake.
    pub fn verify(&self, password: &str) -> bool {
        self.candidate_mic(password).ct_eq(&self.mic).into()
    }

    /// The client MAC implicated in the captured exchange.
    pub fn client_mac(&self) -> MacAddress {
        self.client_mac
    }

    /// The MIC a given password would produce for this handshake's frame.
    ///
    /// Exposed so capture tooling can stamp a freshly captured handshake with
    /// the MIC to verify against, and so tests can build handshakes whose
    /// password is known.
    pub fn candidate_mic(&self, password: &str) -> [u8; 16] {
        let pmk = derive_pmk(password, &self.ssid);
        let ptk = derive_ptk(
            &pmk,
            self.ap_mac,
            self.client_mac,
            &self.anonce,
            &self.snonce,
        );
        let kck = &ptk[..16];
        match self.cipher {
            MicCipher::Tkip => hmac_sha1_mic(kck, &self.eapol_frame),
            MicCipher::Ccmp => aes_cmac(kck, &self.eapol_frame),
        }
    }
}

/// Derive the Pairwise Master Key from a password and SSID.
pub fn derive_pmk(password: &str, ssid: &str) -> [u8; 32] {
    let mut pmk = [0u8; 32];
    pbkdf2_hmac::<Sha1>(password.as_bytes(), ssid.as_bytes(), 4096, &mut pmk);
    pmk
}

/// Derive the 512-bit Pairwise Transient Key (IEEE 802.11 PRF-512).
pub fn derive_ptk(
    pmk: &[u8],
    ap_mac: MacAddress,
    client_mac: MacAddress,
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> [u8; 64] {
    let (min_mac, max_mac) = if ap_mac <= client_mac {
        (ap_mac, client_mac)
    } else {
        (client_mac, ap_mac)
    };
    let (min_nonce, max_nonce) = if anonce <= snonce {
        (anonce.as_slice(), snonce.as_slice())
    } else {
        (snonce.as_slice(), anonce.as_slice())
    };

    let mut b = Vec::with_capacity(2 * 6 + 2 * 32);
    b.extend_from_slice(&min_mac.0);
    b.extend_from_slice(&max_mac.0);
    b.extend_from_slice(min_nonce);
    b.extend_from_slice(max_nonce);

    let output = prf_sha1(pmk, b"Pairwise key expansion", &b, 64);
    let mut ptk = [0u8; 64];
    ptk.copy_from_slice(&output);
    ptk
}

/// IEEE 802.11 PRF: `HMAC-SHA1(K, A || 0 || B || i)` for i = 1, 2, ...
fn prf_sha1(key: &[u8], a: &[u8], b: &[u8], output_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(output_len);
    let mut counter: u8 = 0;
    while out.len() < output_len {
        counter = counter.wrapping_add(1);
        let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(a);
        mac.update(&[0]);
        mac.update(b);
        mac.update(&[counter]);
        out.extend_from_slice(&mac.finalize().into_bytes());
    }
    out.truncate(output_len);
    out
}

/// WPA / TKIP MIC: HMAC-SHA1 keyed by KCK, first 16 bytes.
fn hmac_sha1_mic(kck: &[u8], frame: &[u8]) -> [u8; 16] {
    let mut mac = Hmac::<Sha1>::new_from_slice(kck).expect("HMAC accepts any key length");
    mac.update(frame);
    let digest = mac.finalize().into_bytes();
    let mut mic = [0u8; 16];
    mic.copy_from_slice(&digest[..16]);
    mic
}

/// WPA2 / CCMP MIC: AES-CMAC (RFC 4493).
fn aes_cmac(key: &[u8], message: &[u8]) -> [u8; 16] {
    let cipher = <Aes128 as cipher::KeyInit>::new(GenericArray::from_slice(key));

    let mut l = [0u8; 16];
    cipher.encrypt_block(GenericArray::from_mut_slice(&mut l));
    let k1 = shift_left_xor(&l);
    let k2 = shift_left_xor(&k1);

    let has_partial = !message.len().is_multiple_of(16);
    let block_count = message.len().div_ceil(16);

    let mut x = [0u8; 16];
    for i in 0..block_count {
        let start = i * 16;
        let end = (start + 16).min(message.len());
        let mut m = [0u8; 16];
        m[..end - start].copy_from_slice(&message[start..end]);

        if i == block_count - 1 {
            if has_partial {
                m[end - start] = 0x80;
                xor_into(&mut m, &k1);
            } else {
                xor_into(&mut m, &k2);
            }
        } else {
            xor_into(&mut m, &x);
        }

        cipher.encrypt_block(GenericArray::from_mut_slice(&mut m));
        x = m;
    }

    x
}

/// XOR `b` into `a` in place.
fn xor_into(a: &mut [u8; 16], b: &[u8; 16]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

/// Left-shift a 16-byte block by one bit, XORing in `0x87` when the MSB was
/// set (CMAC subkey generation).
fn shift_left_xor(input: &[u8; 16]) -> [u8; 16] {
    const RB: [u8; 16] = [0x87, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    let msb = input[0] & 0x80 != 0;
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        let next_carry = input[i] >> 7;
        out[i] = (input[i] << 1) | carry;
        carry = next_carry;
    }
    if msb {
        xor_into(&mut out, &RB);
    }
    out
}

/// Which step of the 4-way handshake a parsed EAPOL-Key message belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMessage {
    /// Message 1 (AP → client): carries the ANonce, no MIC.
    M1,
    /// Message 2 (client → AP): carries the SNonce and a MIC.
    M2,
    /// Any other EAPOL-Key message (M3, M4, group keys, unknown).
    Other,
}

/// A parsed pairwise EAPOL-Key message, ready for handshake assembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EapolKey {
    /// Which 4-way handshake message this is.
    pub message: KeyMessage,
    /// The MIC algorithm implied by the key descriptor version.
    pub cipher: MicCipher,
    /// The key nonce (ANonce on M1, SNonce on M2).
    pub nonce: [u8; 32],
    /// The MIC field, meaningful when `has_mic` is set.
    pub mic: [u8; 16],
    /// Whether the frame carried a MIC (M2/M3/M4 do).
    pub has_mic: bool,
    /// The EAPOL frame with the MIC field zeroed — the exact bytes a
    /// candidate password's MIC is computed over.
    pub eapol_frame: Vec<u8>,
    /// Whether the frame was transmitted by the AP.
    pub from_ap: bool,
    /// The client MAC, when the transmitter (or receiver) is a client.
    pub client_mac: Option<MacAddress>,
}

/// Parse a sniffed 802.11 frame as a pairwise EAPOL-Key message.
///
/// Returns `None` for frames that are not data frames carrying an EAPOL-Key
/// payload addressed to `ap_mac`, or whose key descriptor version is unknown.
pub fn parse_eapol_key(frame: &Frame, ap_mac: MacAddress) -> Option<EapolKey> {
    let eapol = find_eapol(&frame.raw)?;
    if eapol.len() < 4 || eapol[1] != 3 {
        return None;
    }
    let body_len = u16::from_be_bytes([eapol[2], eapol[3]]) as usize;
    let body = eapol.get(4..4 + body_len)?;
    if body.len() < 95 {
        return None;
    }

    let key_info = u16::from_le_bytes([body[1], body[2]]);
    // Bit 3 set means a group key handshake, which we cannot verify.
    if key_info & 0x0008 != 0 {
        return None;
    }
    let cipher = match key_info & 0x0007 {
        2 => MicCipher::Tkip,
        3 => MicCipher::Ccmp,
        _ => return None,
    };
    let key_ack = key_info & 0x0020 != 0;
    let key_mic = key_info & 0x0040 != 0;
    let secure = key_info & 0x0080 != 0;

    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&body[13..45]);
    let mut mic = [0u8; 16];
    mic.copy_from_slice(&body[77..93]);

    // Verification input: the full EAPOL frame with the MIC field zeroed.
    let mut eapol_frame = Vec::from(&eapol[..4 + body_len]);
    eapol_frame[4 + 77..4 + 93].fill(0);

    let from_ap = frame.addr2 == Some(ap_mac);
    let client_mac = if from_ap { frame.addr1 } else { frame.addr2 };
    let message = if from_ap && key_ack && !key_mic && !secure {
        KeyMessage::M1
    } else if !from_ap && key_mic && !key_ack && !secure {
        KeyMessage::M2
    } else {
        KeyMessage::Other
    };

    Some(EapolKey {
        message,
        cipher,
        nonce,
        mic,
        has_mic: key_mic,
        eapol_frame,
        from_ap,
        client_mac,
    })
}

/// Assemble a Message 1 + Message 2 pair into a verifiable handshake.
///
/// Returns `None` if the pair is inconsistent (wrong roles, cipher mismatch,
/// M2 without a MIC, or no client MAC).
pub fn extract_handshake(
    ssid: &str,
    ap_mac: MacAddress,
    m1: &EapolKey,
    m2: &EapolKey,
) -> Option<WpaHandshake> {
    if m1.message != KeyMessage::M1
        || m2.message != KeyMessage::M2
        || !m1.from_ap
        || m2.from_ap
        || m1.cipher != m2.cipher
        || !m2.has_mic
    {
        return None;
    }
    let client_mac = m2.client_mac?;
    Some(WpaHandshake::new(
        ssid.to_string(),
        ap_mac,
        client_mac,
        m1.nonce,
        m2.nonce,
        m2.eapol_frame.clone(),
        m2.mic,
        m2.cipher,
    ))
}

/// Locate the EAPOL payload (the bytes after the LLC/SNAP header for the
/// 0x888e ethertype) in a raw frame.
fn find_eapol(raw: &[u8]) -> Option<&[u8]> {
    const SNAP: &[u8] = &[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e];
    raw.windows(SNAP.len())
        .position(|window| window == SNAP)
        .map(|pos| &raw[pos + SNAP.len()..])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Synthetic 802.11 EAPOL-Key frames shared across the crate's tests.
    pub(crate) mod test_helpers {
        use super::*;

        /// A raw 802.11 data frame carrying `eapol` behind an LLC/SNAP header.
        pub fn data_frame(
            addr1: MacAddress,
            addr2: MacAddress,
            addr3: MacAddress,
            eapol: &[u8],
        ) -> Frame {
            let mut raw = Vec::new();
            raw.extend_from_slice(&[0x08, 0x00]); // frame control: data
            raw.extend_from_slice(&[0x00, 0x00]); // duration
            raw.extend_from_slice(&addr1.0);
            raw.extend_from_slice(&addr2.0);
            raw.extend_from_slice(&addr3.0);
            raw.extend_from_slice(&[0x00, 0x00]); // sequence
            raw.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e]);
            raw.extend_from_slice(eapol);
            Frame {
                raw,
                addr1: Some(addr1),
                addr2: Some(addr2),
                addr3: Some(addr3),
                subtype: None,
                channel: Some(6),
            }
        }

        /// An EAPOL-Key payload with the given key info, nonce, and MIC.
        pub fn eapol_key(key_info: u16, nonce: [u8; 32], mic: [u8; 16]) -> Vec<u8> {
            let mut body = Vec::with_capacity(95);
            body.push(0x02); // descriptor type: RSN
            body.extend_from_slice(&key_info.to_le_bytes());
            body.extend_from_slice(&[0x00; 2]); // key length
            body.extend_from_slice(&[0x00; 8]); // replay counter
            body.extend_from_slice(&nonce);
            body.extend_from_slice(&[0x00; 16]); // key IV
            body.extend_from_slice(&[0x00; 8]); // key RSC
            body.extend_from_slice(&[0x00; 8]); // key ID
            body.extend_from_slice(&mic);
            body.extend_from_slice(&[0x00, 0x00]); // key data length
            let mut eapol = Vec::with_capacity(4 + body.len());
            eapol.push(0x02); // EAPOL version
            eapol.push(0x03); // EAPOL-Key
            eapol.extend_from_slice(&(body.len() as u16).to_be_bytes());
            eapol.extend_from_slice(&body);
            eapol
        }

        /// A synthetic Message 1 (AP → client, ANonce, no MIC).
        pub fn m1_frame(ap: MacAddress, client: MacAddress, anonce: [u8; 32]) -> Frame {
            let key_info = 0x0003 | 0x0020; // CCMP pairwise, key ack
            data_frame(client, ap, ap, &eapol_key(key_info, anonce, [0u8; 16]))
        }

        /// A synthetic Message 2 (client → AP) whose MIC was computed for
        /// `password`, returning the frame and the MIC.
        pub fn m2_frame(
            ap: MacAddress,
            client: MacAddress,
            ssid: &str,
            password: &str,
            anonce: [u8; 32],
            snonce: [u8; 32],
        ) -> (Frame, [u8; 16]) {
            let key_info = 0x0003 | 0x0040; // CCMP pairwise, key mic
            let eapol = eapol_key(key_info, snonce, [0u8; 16]);
            let pmk = derive_pmk(password, ssid);
            let ptk = derive_ptk(&pmk, ap, client, &anonce, &snonce);
            let mic = aes_cmac(&ptk[..16], &eapol);
            (
                data_frame(ap, client, ap, &eapol_key(key_info, snonce, mic)),
                mic,
            )
        }
    }

    /// RFC 6070 PBKDF2-HMAC-SHA1 test vector: P="password", S="salt",
    /// c=4096, dkLen=20.
    #[test]
    fn pbkdf2_matches_rfc6070_vector() {
        let mut dk = [0u8; 20];
        pbkdf2_hmac::<Sha1>(b"password", b"salt", 4096, &mut dk);
        let expected = [
            0x4b, 0x00, 0x79, 0x01, 0xb7, 0x65, 0x48, 0x9a, 0xbe, 0xad, 0x49, 0xd9, 0x26, 0xf7,
            0x21, 0xd0, 0x65, 0xa4, 0x29, 0xc1,
        ];
        assert_eq!(dk, expected);
    }

    /// Build a handshake whose MIC was computed with a known password, then
    /// check that only that password verifies.
    fn synthetic_handshake(cipher: MicCipher) -> (WpaHandshake, &'static str) {
        const PASSWORD: &str = "S3cret-Pass!";
        let ssid = "HomeWiFi";
        let ap_mac: MacAddress = "00:11:22:33:44:55".parse().unwrap();
        let client_mac: MacAddress = "66:77:88:99:aa:bb".parse().unwrap();
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];

        // A minimal EAPOL frame body: 802.1x header + EAPOL key data with a
        // 16-byte MIC field (zeros here, zeroed for verification).
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x01, 0x00, 0x3a, 0x00, 0x02, 0x01]);
        frame.extend_from_slice(&[0x00; 12]); // key descriptors up to nonces
        frame.extend_from_slice(&anonce);
        frame.extend_from_slice(&snonce);
        frame.extend_from_slice(&[0x00; 8]);
        frame.extend_from_slice(&[0x00; 16]); // MIC slot
        frame.extend_from_slice(&[0x00; 16]);

        let pmk = derive_pmk(PASSWORD, ssid);
        let ptk = derive_ptk(&pmk, ap_mac, client_mac, &anonce, &snonce);
        let kck = &ptk[..16];
        let mic = match cipher {
            MicCipher::Tkip => hmac_sha1_mic(kck, &frame),
            MicCipher::Ccmp => aes_cmac(kck, &frame),
        };

        let handshake = WpaHandshake::new(
            ssid.into(),
            ap_mac,
            client_mac,
            anonce,
            snonce,
            frame,
            mic,
            cipher,
        );
        (handshake, PASSWORD)
    }

    #[test]
    fn correct_password_verifies_tkip() {
        let (handshake, password) = synthetic_handshake(MicCipher::Tkip);
        assert!(handshake.verify(password));
    }

    #[test]
    fn wrong_password_fails_tkip() {
        let (handshake, _) = synthetic_handshake(MicCipher::Tkip);
        assert!(!handshake.verify("wrong-password"));
    }

    #[test]
    fn correct_password_verifies_ccmp() {
        let (handshake, password) = synthetic_handshake(MicCipher::Ccmp);
        assert!(handshake.verify(password));
    }

    #[test]
    fn wrong_password_fails_ccmp() {
        let (handshake, _) = synthetic_handshake(MicCipher::Ccmp);
        assert!(!handshake.verify("wrong-password"));
    }

    #[test]
    fn pmk_is_deterministic_and_32_bytes() {
        let a = derive_pmk("password123", "MyWiFi");
        let b = derive_pmk("password123", "MyWiFi");
        assert_eq!(a, b);
        let c = derive_pmk("password124", "MyWiFi");
        assert_ne!(a, c);
    }

    #[test]
    fn ptk_is_64_bytes_and_ordered_independently() {
        let pmk = derive_pmk("x", "y");
        let ap: MacAddress = "00:11:22:33:44:55".parse().unwrap();
        let client: MacAddress = "66:77:88:99:aa:bb".parse().unwrap();
        let anonce = [7u8; 32];
        let snonce = [9u8; 32];

        let swapped_macs = derive_ptk(&pmk, client, ap, &anonce, &snonce);
        let normal = derive_ptk(&pmk, ap, client, &anonce, &snonce);
        assert_eq!(
            normal, swapped_macs,
            "PTK must be order-independent in its inputs"
        );

        let swapped_nonces = derive_ptk(&pmk, ap, client, &snonce, &anonce);
        assert_eq!(normal, swapped_nonces);
    }

    #[test]
    fn prf_output_len_matches_request() {
        let out = prf_sha1(&[1u8; 32], b"label", &[2u8; 4], 64);
        assert_eq!(out.len(), 64);
    }

    #[test]
    fn parses_m1_and_m2_from_data_frames() {
        let ap: MacAddress = "00:11:22:33:44:55".parse().unwrap();
        let client: MacAddress = "66:77:88:99:aa:bb".parse().unwrap();
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];

        let m1 = parse_eapol_key(&test_helpers::m1_frame(ap, client, anonce), ap).unwrap();
        assert_eq!(m1.message, KeyMessage::M1);
        assert!(m1.from_ap);
        assert_eq!(m1.nonce, anonce);
        assert_eq!(m1.cipher, MicCipher::Ccmp);
        assert!(!m1.has_mic);

        let (m2_frame, mic) =
            test_helpers::m2_frame(ap, client, "HomeWiFi", "S3cret-Pass!", anonce, snonce);
        let m2 = parse_eapol_key(&m2_frame, ap).unwrap();
        assert_eq!(m2.message, KeyMessage::M2);
        assert!(!m2.from_ap);
        assert_eq!(m2.nonce, snonce);
        assert_eq!(m2.mic, mic);
        assert!(m2.has_mic);
    }

    #[test]
    fn extracted_handshake_verifies_only_real_password() {
        let ap: MacAddress = "00:11:22:33:44:55".parse().unwrap();
        let client: MacAddress = "66:77:88:99:aa:bb".parse().unwrap();
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];

        let m1 = parse_eapol_key(&test_helpers::m1_frame(ap, client, anonce), ap).unwrap();
        let (m2_frame, _) =
            test_helpers::m2_frame(ap, client, "HomeWiFi", "S3cret-Pass!", anonce, snonce);
        let m2 = parse_eapol_key(&m2_frame, ap).unwrap();

        let handshake = extract_handshake("HomeWiFi", ap, &m1, &m2).unwrap();
        assert!(handshake.verify("S3cret-Pass!"));
        assert!(!handshake.verify("wrong-password"));
    }

    #[test]
    fn m1_without_key_ack_is_not_m1() {
        let ap: MacAddress = "00:11:22:33:44:55".parse().unwrap();
        let frame = test_helpers::data_frame(
            ap,
            ap,
            ap,
            &test_helpers::eapol_key(0x0003, [7u8; 32], [0u8; 16]),
        );
        let parsed = parse_eapol_key(&frame, ap).unwrap();
        assert_eq!(parsed.message, KeyMessage::Other);
    }

    #[test]
    fn group_key_handshakes_are_ignored() {
        let ap: MacAddress = "00:11:22:33:44:55".parse().unwrap();
        let client: MacAddress = "66:77:88:99:aa:bb".parse().unwrap();
        let frame = test_helpers::data_frame(
            ap,
            client,
            ap,
            &test_helpers::eapol_key(0x0003 | 0x0008, [7u8; 32], [0u8; 16]),
        );
        assert!(parse_eapol_key(&frame, ap).is_none());
    }

    #[test]
    fn ignores_non_eapol_and_short_frames() {
        let ap: MacAddress = "00:11:22:33:44:55".parse().unwrap();
        let plain = Frame {
            raw: vec![0x08, 0x00, 0xaa, 0xaa, 0x03, 0x00],
            addr1: None,
            addr2: None,
            addr3: None,
            subtype: None,
            channel: Some(6),
        };
        assert!(parse_eapol_key(&plain, ap).is_none());

        let truncated = test_helpers::data_frame(ap, ap, ap, &[0x02, 0x03, 0x00, 0x10]);
        assert!(parse_eapol_key(&truncated, ap).is_none());
    }

    #[test]
    fn extract_rejects_mismatched_pairs() {
        let ap: MacAddress = "00:11:22:33:44:55".parse().unwrap();
        let client: MacAddress = "66:77:88:99:aa:bb".parse().unwrap();
        let anonce = [0x11u8; 32];
        let snonce = [0x22u8; 32];
        let m1 = parse_eapol_key(&test_helpers::m1_frame(ap, client, anonce), ap).unwrap();
        let (m2_frame, _) =
            test_helpers::m2_frame(ap, client, "HomeWiFi", "S3cret-Pass!", anonce, snonce);
        let m2 = parse_eapol_key(&m2_frame, ap).unwrap();

        // Two M1s, no M2.
        assert!(extract_handshake("HomeWiFi", ap, &m1, &m1).is_none());
        // M2 treated as M1 (roles swapped).
        assert!(extract_handshake("HomeWiFi", ap, &m2, &m2).is_none());
    }
}
