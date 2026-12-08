//! HiSight legacy TCP media depacketizer (RTP -> PES -> AES-128-CTR -> access unit).
//!
//! Wire format was reverse engineered from `HuaweiCastPlusEngine.jar`
//! (sink SDK), classes:
//!   * `com.huawei.hisight.hisight.media.a.d`  — RTP/PES depacketizer + assembly
//!   * `com.huawei.hisight.hisight.media.receiver.b` — TCP transport framing
//!   * `com.huawei.hisight.hisight.c.a`        — AES-CTR record layout
//!
//! Transport note: on the legacy TCP path the receiver first reads a 4-byte
//! BIG-ENDIAN frame length (valid range 1..=10 MiB) and then exactly that many
//! bytes; that blob is ONE RTP packet and is the expected input of
//! [`Depacketizer::push`] (the 4-byte prefix itself is *not* part of `packet`).
//! Keep-alive/socket options belong to the transport owner, not this module.
//!
//! Per-packet layout (verified against `media.a.d.a(byte[], long)`):
//!   RTP: `V=2` (bits 7..6 of byte 0), no padding, X bit (0x10) optional,
//!        CC (byte 0 & 0x0F) CSRCs, marker (byte 1 & 0x80),
//!        payload type byte 1 & 0x7F: 96 = video, 97/98 = audio,
//!        seq = BE16 at [2..4], timestamp BE32 at [4..8] (unused here),
//!        SSRC BE32 at [8..12], CSRCs follow, header length = 12 + 4*CC.
//!   Huawei X extension when X bit set:
//!        video: BE16 flag (bit 0 must be 1), BE16 ext length, then that many
//!               bytes skipped (display/rotation metadata, not needed here);
//!        audio: a single flag byte.
//!   Assembly: payload bytes accumulate in a buffer per stream; a packet with
//!        the marker bit ends an access unit and the accumulated bytes are
//!        parsed as ONE PES. A sequence discontinuity clears the buffer and
//!        suppresses output until the next marker (matches
//!        `d.a(boolean,int,int,byte[])` / `d.a(boolean,int)`).
//!   PES: BE24 start code 0x000001, byte[3] stream id, BE16 length at [4..6]
//!        (0 or exactly frame_len-6), byte[6] == 0x84, byte[7] & 0x80 must be
//!        set (PTS present; bit 0 = optional "ES-rate" block), byte[8] =
//!        header data length, 5-byte MPEG PTS at [9..14]. Payload starts at
//!        14 + hdr_len (+1 when the ES-rate block is present, per the SDK).
//!   Record: the ES slice is `IV[16] || AES-128-CTR(ciphertext)` using the
//!        16-byte session key established by the authenticated HiChain
//!        handshake. CTR is the full 128-bit big-endian counter
//!        (JCA `AES/CTR/NoPadding`), freshly keyed per record from the IV.
//!
//! The session key MUST come from the completed authenticated session; there
//! is no key derivation in this module by design.

use std::io::{self, ErrorKind};

use aes::Aes128;
use aes::cipher::{InnerIvInit, KeyInit, StreamCipher};

/// 90 kHz PTS clock of the PES timestamps carried in [`AccessUnit::pts`].
pub const PTS_CLOCK_HZ: u64 = 90_000;

const RTP_PT_VIDEO: u8 = 96;
const RTP_PT_AUDIO: [u8; 2] = [97, 98];
/// The SDK wraps sequence numbers at 65_000 (not 65_536) — kept for parity.
const SEQ_WRAP: u16 = 65_000;
const MAX_FRAME: usize = 10 * 1024 * 1024;

/// One decoded access unit.
///
/// * `pts` — raw 33-bit PES PTS in 90 kHz ticks (the SDK converts with
///   `*100/9` to µs; the unconverted value is preserved here).
/// * `data` — decrypted elementary stream: Annex B H.264/H.265 for video,
///   raw AAC-LC (48 kHz stereo, config 0x11 0x90) frames for audio.
/// * `keyframe` — audio is always `false`; for video it is a best-effort
///   Annex B scan for an IDR NAL unit (H.264 type 5, H.265 types 19-21).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessUnit {
    pub pts: u64,
    pub data: Vec<u8>,
    pub keyframe: bool,
}

/// Streaming depacketizer for one media direction (video or audio).
///
/// Create two instances with the same 16-byte session key: one with
/// `is_audio = false` for the video port, one with `is_audio = true` for the
/// audio port (+1) connection.
pub struct Depacketizer {
    aes: Aes128,
    is_audio: bool,
    buf: Vec<u8>,
    last_seq: Option<u16>,
    disorder: bool,
}

impl Depacketizer {
    pub fn new(key: &[u8; 16], is_audio: bool) -> Self {
        Self {
            aes: Aes128::new(key.into()),
            is_audio,
            buf: Vec::with_capacity(64 * 1024),
            last_seq: None,
            disorder: false,
        }
    }

    /// Feed one RTP packet (length prefix already stripped by the transport).
    ///
    /// Returns `Ok(Some(au))` when a marker packet completed an access unit,
    /// `Ok(None)` while fragments accumulate or when output is suppressed
    /// while resynchronizing after packet loss, `Err(InvalidData)` on
    /// structural corruption. (The SDK logs and drops malformed frames; an
    /// error is surfaced here so the caller can decide whether to tear the
    /// session down.)
    pub fn push(&mut self, packet: &[u8]) -> io::Result<Option<AccessUnit>> {
        if packet.len() < 12 {
            return Err(malformed("RTP packet shorter than 12-byte header"));
        }
        let b0 = packet[0];
        if b0 >> 6 != 2 {
            return Err(malformed("unsupported RTP version"));
        }
        if b0 & 0x20 != 0 {
            // SDK `e(int)`: padding/fill bit is rejected outright.
            return Err(malformed("RTP padding bit set"));
        }
        let marker = packet[1] & 0x80 != 0;
        let payload_type = packet[1] & 0x7F;
        let type_ok = if self.is_audio {
            payload_type == RTP_PT_AUDIO[0] || payload_type == RTP_PT_AUDIO[1]
        } else {
            payload_type == RTP_PT_VIDEO
        };
        if !type_ok {
            return Err(malformed(format!(
                "unexpected RTP payload type {payload_type}"
            )));
        }
        let seq = u16::from_be_bytes([packet[2], packet[3]]);

        let cc = (b0 & 0x0F) as usize;
        let mut idx = 12 + 4 * cc; // fixed header + CSRC list
        if packet.len() < idx {
            return Err(malformed("RTP CSRC overruns packet"));
        }
        if b0 & 0x10 != 0 {
            // Huawei RTP extension.
            if self.is_audio {
                idx += 1;
            } else {
                if packet.len() < idx + 4 {
                    return Err(malformed("truncated RTP extension header"));
                }
                let flag = u16::from_be_bytes([packet[idx], packet[idx + 1]]);
                if flag & 1 != 1 {
                    return Err(malformed("RTP extension flag byte not odd"));
                }
                let ext_len = u16::from_be_bytes([packet[idx + 2], packet[idx + 3]]) as usize;
                idx += 4 + ext_len;
            }
        }
        if idx > packet.len() {
            return Err(malformed("RTP extension overruns packet"));
        }
        let payload = &packet[idx..];
        if self.buf.len() + payload.len() > MAX_FRAME {
            return Err(malformed("accumulated frame exceeds 10 MiB"));
        }

        // Sequence continuity / loss resynchronization.
        if let Some(last) = self.last_seq {
            let continuous =
                seq == last.wrapping_add(1) || (seq == 0 && last.wrapping_add(1) == SEQ_WRAP);
            if !continuous {
                self.disorder = true;
                self.buf.clear();
            }
        }
        self.last_seq = Some(seq);
        if !marker {
            if !self.disorder {
                self.buf.extend_from_slice(payload);
            }
            return Ok(None);
        }
        if std::mem::take(&mut self.disorder) {
            self.buf.clear();
            return Ok(None);
        }
        if self.buf.is_empty() {
            return if payload.is_empty() {
                Ok(None)
            } else {
                Self::parse_pes(&self.aes, self.is_audio, payload).map(Some)
            };
        }
        self.buf.extend_from_slice(payload);
        let unit = Self::parse_pes(&self.aes, self.is_audio, &self.buf);
        self.buf.clear();
        unit.map(Some)
    }

    fn parse_pes(aes: &Aes128, is_audio: bool, frame: &[u8]) -> io::Result<AccessUnit> {
        if frame.len() < 14 {
            return Err(malformed("PES frame shorter than 14 bytes"));
        }
        let start_code =
            (u32::from(frame[0]) << 16) | (u32::from(frame[1]) << 8) | u32::from(frame[2]);
        if start_code != 1 {
            return Err(malformed("PES start code is not 0x000001"));
        }
        let pes_len = u16::from_be_bytes([frame[4], frame[5]]) as usize;
        if pes_len != 0 && pes_len + 6 != frame.len() {
            return Err(malformed("PES length field disagrees with frame length"));
        }
        if frame[6] != 0x84 {
            return Err(malformed("PES flags1 is not 0x84"));
        }
        if frame[7] & 0x80 == 0 {
            return Err(malformed("PES header without PTS"));
        }
        let es_rate_block = frame[7] & 0x01 != 0;
        let hdr_len = frame[8] as usize;

        let pts = read_pts(&frame[9..14]);

        let mut payload_at = 14 + hdr_len;
        if es_rate_block && hdr_len > 0 {
            payload_at += 1;
        }
        if payload_at > frame.len() {
            return Err(malformed("PES header data length overruns frame"));
        }
        let record = &frame[payload_at..];
        if record.len() < 16 {
            return Err(malformed("encrypted ES shorter than the 16-byte IV"));
        }
        let (iv, body) = record.split_first_chunk::<16>().unwrap();
        let mut data = body.to_vec();
        ctr_xor(aes, iv, &mut data);

        let keyframe = !is_audio && scan_annexb_idr(&data);
        Ok(AccessUnit {
            pts,
            data,
            keyframe,
        })
    }
}

/// 5-byte packed MPEG PTS -> raw 33-bit value in 90 kHz ticks.
fn read_pts(b: &[u8]) -> u64 {
    (u64::from(b[0] & 0x06) << 29)
        | (u64::from(b[1]) << 22)
        | (u64::from(b[2] & 0xFE) << 14)
        | (u64::from(b[3]) << 7)
        | (u64::from(b[4] & 0xFE) >> 1)
}

/// AES-128-CTR keystream XOR with the full 128-bit big-endian counter
/// (matches JCA `AES/CTR/NoPadding`, which the SDK uses).
fn ctr_xor(aes: &Aes128, iv: &[u8; 16], data: &mut [u8]) {
    let core = ctr::CtrCore::inner_iv_init(aes.clone(), iv.into());
    ctr::Ctr128BE::from_core(core).apply_keystream(data);
}

// Stop at the first H.264 slice; scanning the entire interframe is unnecessary.
fn scan_annexb_idr(data: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 3 < data.len() {
        if data[i] != 0 || data[i + 1] != 0 {
            i += 1;
            continue;
        }
        let nal_at = if data[i + 2] == 1 {
            Some(i + 3)
        } else if data[i + 2] == 0 && i + 4 < data.len() && data[i + 3] == 1 {
            Some(i + 4)
        } else {
            i += 1;
            continue;
        };
        if let Some(p) = nal_at {
            if let Some(&nal) = data.get(p) {
                match nal & 0x1f {
                    1..=4 => return false,
                    5 => return true,
                    _ => {}
                }
            }
            i = p;
        }
    }
    false
}

fn malformed(reason: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, reason.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::Block;
    use aes::cipher::BlockEncrypt;

    const KEY: [u8; 16] = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ];

    fn encrypt_record(key: &[u8; 16], iv: [u8; 16], plain: &[u8]) -> Vec<u8> {
        let aes = Aes128::new(key.into());
        let mut out = iv.to_vec();
        out.extend_from_slice(plain);
        ctr_xor(&aes, &iv, &mut out[16..]);
        out
    }

    fn make_pes(pts: u64, record: &[u8]) -> Vec<u8> {
        let mut pes = vec![
            0x00,
            0x00,
            0x01,
            0xE0, // start code + video stream id
            0x00,
            0x00, // pes_length, filled below
            0x84,
            0x80, // flags1 (verified constant), flags2 = PTS only
            0x00, // header data length
            // 5-byte packed PTS
            ((pts >> 29) & 0x06) as u8 | 0x21,
            (pts >> 22) as u8,
            ((pts >> 14) & 0xFE) as u8 | 0x01,
            (pts >> 7) as u8,
            ((pts << 1) & 0xFE) as u8 | 0x01,
        ];
        let len = pes.len() + record.len() - 6;
        pes[4] = (len >> 8) as u8;
        pes[5] = len as u8;
        pes.extend_from_slice(record);
        pes
    }

    fn make_rtp(marker: bool, payload_type: u8, seq: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x80u8, payload_type];
        if marker {
            p[1] |= 0x80;
        }
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&12345u32.to_be_bytes()); // RTP timestamp
        p.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes()); // SSRC
        p.extend_from_slice(payload);
        p
    }

    const AVC_IDR: &[u8] = &[0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0xA0];
    const AVC_PFRAME: &[u8] = &[0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x02, 0x05];
    const AAC_FRAME: &[u8] = &[0x21, 0x10, 0x33, 0x44];

    #[test]
    fn ctr_matches_jca_aes_ctr_vector() {
        // Reference vector produced with JCA `AES/CTR/NoPadding` — the exact
        // cipher mode the phone side uses — over two blocks, so it also pins
        // the full-block big-endian counter increment:
        //   key       2b7e151628aed2a6abf7158809cf4f3c
        //   counter   f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff
        //   plain  -> 6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
        //   cipher -> 874d6191b620e3261bef6864990db6ce 9806f66b7970fdff8617187bb9fffdff
        let aes = Aes128::new((&KEY).into());
        let mut data = [
            0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26, 0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d,
            0xb6, 0xce, 0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff, 0x86, 0x17, 0x18, 0x7b,
            0xb9, 0xff, 0xfd, 0xff,
        ];
        ctr_xor(
            &aes,
            &[
                0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
                0xfe, 0xff,
            ],
            &mut data,
        );
        assert_eq!(
            data,
            [
                0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
                0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
                0x45, 0xaf, 0x8e, 0x51
            ]
        );
    }

    #[test]
    fn ctr_multi_block_counter_increments_whole_block() {
        let aes = Aes128::new((&KEY).into());
        let iv = [0u8; 16];
        let plain = vec![0xA5; 40];
        let mut data = plain.clone();
        ctr_xor(&aes, &iv, &mut data);
        // Recompute the expected keystream block-by-block.
        let mut expect = plain;
        let mut counter = Block::from(iv);
        for chunk in expect.chunks_mut(16) {
            let mut ks = counter;
            aes.encrypt_block(&mut ks);
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= k;
            }
            counter = Block::from(
                u128::from_be_bytes(counter.into())
                    .wrapping_add(1)
                    .to_be_bytes(),
            );
        }
        assert_eq!(data, expect);
        // Counter wrapped past block 2 boundary => not a plain repetition.
        assert_ne!(&data[0..16], &data[16..32]);
    }

    #[test]
    fn video_marker_packet_yields_keyframe_access_unit() {
        let mut dep = Depacketizer::new(&KEY, false);
        let record = encrypt_record(&KEY, [7; 16], AVC_IDR);
        let pes = make_pes(90_000 * 3 + 1, &record);
        let au = dep
            .push(&make_rtp(true, 96, 100, &pes))
            .unwrap()
            .expect("AU");
        assert_eq!(au.pts, 90_000 * 3 + 1);
        assert_eq!(au.data, AVC_IDR);
        assert!(au.keyframe);
    }

    #[test]
    fn fragments_accumulate_until_marker() {
        let mut dep = Depacketizer::new(&KEY, false);
        let record = encrypt_record(&KEY, [9; 16], AVC_PFRAME);
        let pes = make_pes(90_000, &record);
        let (head, tail) = pes.split_at(20);
        assert!(dep.push(&make_rtp(false, 96, 0, head)).unwrap().is_none());
        let au = dep.push(&make_rtp(true, 96, 1, tail)).unwrap().expect("AU");
        assert_eq!(au.pts, 90_000);
        assert_eq!(au.data, AVC_PFRAME);
        assert!(!au.keyframe);
    }

    #[test]
    fn sequence_gap_suppresses_recovery_access_unit() {
        let mut dep = Depacketizer::new(&KEY, false);
        let record = encrypt_record(&KEY, [3; 16], AVC_IDR);
        let pes = make_pes(1, &record);
        assert!(
            dep.push(&make_rtp(false, 96, 10, &pes[..8]))
                .unwrap()
                .is_none()
        );
        // 10 -> 12 is a discontinuity: partial data is dropped.
        assert!(
            dep.push(&make_rtp(true, 96, 12, &pes[8..]))
                .unwrap()
                .is_none()
        );
        // Resynchronized: 13 with marker delivers normally.
        let au = dep
            .push(&make_rtp(true, 96, 13, &pes))
            .unwrap()
            .expect("AU");
        assert_eq!(au.pts, 1);
    }

    #[test]
    fn sdk_wrap_quirk_seq_65000_to_zero_is_continuous() {
        let mut dep = Depacketizer::new(&KEY, false);
        let record = encrypt_record(&KEY, [4; 16], AVC_IDR);
        let pes = make_pes(2, &record);
        assert!(
            dep.push(&make_rtp(false, 96, 64_999, &pes[..8]))
                .unwrap()
                .is_none()
        );
        let au = dep
            .push(&make_rtp(true, 96, 0, &pes[8..]))
            .unwrap()
            .expect("AU");
        assert_eq!(au.pts, 2);
    }

    #[test]
    fn audio_payload_types_and_raw_aac_output() {
        for pt in [97u8, 98] {
            let mut dep = Depacketizer::new(&KEY, true);
            let record = encrypt_record(&KEY, [5; 16], AAC_FRAME);
            let pes = make_pes(90_000 * 4, &record);
            let au = dep.push(&make_rtp(true, pt, 7, &pes)).unwrap().expect("AU");
            assert_eq!(au.data, AAC_FRAME);
            assert!(!au.keyframe);
        }
    }

    #[test]
    fn audio_extension_byte_and_video_extension_block_are_skipped() {
        // Audio: X bit -> one flag byte before the PES.
        let mut dep = Depacketizer::new(&KEY, true);
        let record = encrypt_record(&KEY, [6; 16], AAC_FRAME);
        let pes = make_pes(5, &record);
        let mut pkt = make_rtp(true, 97, 0, &pes);
        pkt[0] |= 0x10;
        pkt.insert(12, 0x01); // audio expand flag
        let au = dep.push(&pkt).unwrap().expect("AU");
        assert_eq!(au.data, AAC_FRAME);

        // Video: X bit -> odd BE16 flag, BE16 length, payload bytes.
        let mut dep = Depacketizer::new(&KEY, false);
        let record = encrypt_record(&KEY, [6; 16], AVC_IDR);
        let pes = make_pes(6, &record);
        let mut pkt = make_rtp(true, 96, 0, &pes);
        pkt[0] |= 0x10;
        let ext: [u8; 8] = [0x00, 0x01, 0x00, 0x04, 0x10, 0x01, 0xAA, 0xBB];
        pkt.splice(12..12, ext);
        let au = dep.push(&pkt).unwrap().expect("AU");
        assert_eq!(au.data, AVC_IDR);
    }

    #[test]
    fn pes_with_es_rate_block_and_header_data_shifts_payload() {
        let mut dep = Depacketizer::new(&KEY, false);
        let record = encrypt_record(&KEY, [8; 16], AVC_PFRAME);
        let mut pes = make_pes(90_000, &record);
        pes[7] = 0x81; // PTS + ES-rate block flag
        pes[8] = 0x03; // header data length
        pes.splice(14..14, [0x8E, 0x11, 0x22, 0x33]); // identifier + 3 bytes
        let len = pes.len() - 6;
        pes[4] = (len >> 8) as u8;
        pes[5] = len as u8;
        let au = dep.push(&make_rtp(true, 96, 0, &pes)).unwrap().expect("AU");
        assert_eq!(au.data, AVC_PFRAME);
    }

    #[test]
    fn zero_pes_length_is_accepted() {
        let mut dep = Depacketizer::new(&KEY, false);
        let record = encrypt_record(&KEY, [1; 16], AVC_IDR);
        let mut pes = make_pes(90_000, &record);
        pes[4] = 0;
        pes[5] = 0; // unbounded PES length
        let au = dep.push(&make_rtp(true, 96, 0, &pes)).unwrap().expect("AU");
        assert_eq!(au.data, AVC_IDR);
    }

    #[test]
    fn rejects_structural_corruption() {
        // A fresh depacketizer per case: one rejected packet already advances
        // the sequence tracker, which would suppress later cases.
        let bad = |packet: &[u8]| Depacketizer::new(&KEY, false).push(packet).is_err();
        assert!(bad(&[0x80, 0xE0, 0, 0, 0, 0, 0, 0])); // shorter than header
        assert!(bad(&[0x40, 0xE0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])); // version 1
        assert!(bad(&[0xA0, 0xE0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])); // padding bit
        assert!(
            Depacketizer::new(&KEY, true)
                .push(&make_rtp(true, 96, 0, &[0; 32]))
                .is_err()
        ); // video PT on audio depacketizer

        let record = encrypt_record(&KEY, [2; 16], AVC_IDR);

        let mut pes = make_pes(1, &record);
        pes[6] = 0x00; // flags1 != 0x84
        assert!(bad(&make_rtp(true, 96, 0, &pes)));

        let mut pes = make_pes(1, &record);
        pes[7] = 0x00; // no PTS flag
        assert!(bad(&make_rtp(true, 96, 0, &pes)));

        let mut pes = make_pes(1, &record);
        pes[4] = 0xFF; // length disagrees with frame length
        assert!(bad(&make_rtp(true, 96, 0, &pes)));

        let mut pes = make_pes(1, &record);
        pes[0] = 0xFF; // broken start code
        assert!(bad(&make_rtp(true, 96, 0, &pes)));

        let short_record = [0x11u8; 10]; // no room for even the 16-byte IV
        let pes = make_pes(1, &short_record);
        assert!(bad(&make_rtp(true, 96, 0, &pes))); // record shorter than 16 bytes
    }
}
