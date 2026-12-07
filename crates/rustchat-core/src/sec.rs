//! Encrypted packet framing, ported from `flylibc/lib/FlySec.c` (and the AES-CTR part of
//! `FlyAes.c`).
//!
//! [`Sec`] turns application data into self-delimiting encrypted packets that can be sent over a
//! byte stream such as TCP, and back again. It knows nothing about chat; [`crate::chatsec`]
//! builds on it.
//!
//! # Wire format
//!
//! Every packet is:
//!
//! ```text
//!  byte 0      1      2..3        4..5          6..7         8..          8+hdrLen..
//! +------+------+-----------+-------------+------------+-------------+-------------------+
//! | 0xfe | 0x01 |  crc-16   |  totalLen   |   hdrLen   |  header...  | encrypted data... |
//! +------+------+-----------+-------------+------------+-------------+-------------------+
//! ```
//!
//! - `0xfe` is a sync byte. If the stream gets out of step (for example a partial packet when
//!   the other side disconnects), the receiver throws bytes away until it finds another `0xfe`
//!   that starts a valid packet. The C code calls bad bytes "fuzz".
//! - `0x01` is the format version.
//! - All 16-bit numbers are big-endian.
//! - `crc-16` covers everything after the 8-byte preamble: header plus encrypted data. See
//!   [`crc16`].
//! - `totalLen` is the length of the whole packet, preamble included.
//! - `hdrLen` is the length of the plain-text header. The header is not encrypted. The chat
//!   layer puts `user,nonce,` there, so the receiver can pick the right key.
//! - The data is padded to a multiple of 16 bytes (see below), then encrypted with AES-256 in
//!   CTR mode. There is always at least one 16-byte block.
//!
//! # Encryption details
//!
//! - **Key:** the first 32 bytes of the key material, zero-filled if shorter. The chat layer
//!   uses the password plus its terminating NUL, so the password `cats` gives the key
//!   `b"cats\0"` followed by 27 zero bytes. (This is not a real key-derivation function, but it
//!   is what the C code does, and matching it is required to interoperate.)
//! - **Counter (IV):** the nonce written as decimal ASCII text, zero-filled to 16 bytes. The
//!   nonce `1234` gives the counter block `b"1234"` followed by 12 zero bytes. The counter is
//!   reset to that value at the start of every packet and incremented as a 128-bit big-endian
//!   number for each block, which is standard AES-CTR (the same as tiny-AES's
//!   `AES_CTR_xcrypt_buffer()`).
//! - **Padding:** if the data length isn't a multiple of 16, the last block is filled with
//!   PKCS#7-style bytes, each equal to the number of pad bytes (1 to 15). A full last block gets
//!   no padding at all, unlike real PKCS#7. Chat packets always end in a NUL, so the receiver
//!   can't confuse a NUL with padding.
//!
//! # Limits
//!
//! A `Sec` has a stream buffer of a fixed size (rounded up to 16 bytes). A packet larger than the
//! buffer can't be encoded, and a receiver discards incoming packets larger than its own buffer,
//! so both ends must use the same size. The chat programs use
//! [`crate::CHAT_SEC_PACKET_SIZE`] (258, rounded up to 272).

use aes::Aes256;
use aes::cipher::{BlockCipherEncrypt, KeyInit};

/// Size of the fixed packet preamble in bytes (C: `FLY_SEC_PREAMBLE_SIZE`).
pub const PREAMBLE_SIZE: usize = 8;

/// No stream may be bigger than this (C: `FLY_SEC_MAX_SIZE`).
pub const MAX_SIZE: usize = 0xfe00;

/// AES block size in bytes.
const BLOCK_LEN: usize = 16;

/// AES-256 key size in bytes.
const KEY_LEN: usize = 32;

/// First byte of every packet.
const SYNC_BYTE: u8 = 0xfe;

/// Second byte of every packet: the format version.
const VERSION_BYTE: u8 = 0x01;

/// What [`Sec::decode_preamble`] found at the front of the stream (C: `secErr_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Preamble {
    /// A complete, valid packet is ready. Holds `(hdr_len, total_len)`.
    Ready(usize, usize),
    /// The start of a packet (or nothing) is there, but it isn't complete yet.
    Incomplete,
    /// The front of the stream is bad data.
    Fuzz,
}

/// The 16-bit CRC used in the packet preamble (C: `SecCrc()`).
///
/// It is the CRC-16/DNP bit-by-bit algorithm with an unusual start value: reflected polynomial
/// `0xa6bc`, initial value `!0x1d0f` (`0xe2f0`), final XOR `0xffff`.
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = !0x1d0f;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa6bc
            } else {
                crc >> 1
            };
        }
    }
    crc ^ 0xffff
}

/// Pads `data` to a multiple of 16 bytes as described in the [module docs](self), and returns
/// the new length (C: `FlySecPad()`). `data` must have room for up to 15 more bytes.
pub fn pad(data: &mut Vec<u8>) -> usize {
    let rem = data.len() % BLOCK_LEN;
    if rem != 0 {
        let n_pad = BLOCK_LEN - rem;
        data.resize(data.len() + n_pad, n_pad as u8);
    }
    data.len()
}

/// Returns the length of `data` with its padding removed (C: `FlySecPadRemove()`).
///
/// If the last byte is 1 to 15, up to that many trailing bytes equal to it are dropped. Anything
/// else (including a length that isn't a multiple of 16) leaves the length unchanged.
pub fn pad_remove_len(data: &[u8]) -> usize {
    let mut len = data.len();
    if len > 0 && len.is_multiple_of(BLOCK_LEN) {
        let n_pad = data[len - 1];
        if (1..=0x0f).contains(&n_pad) {
            // Same loop as the C code: stop early if a byte doesn't match.
            let mut i = 1;
            while i <= n_pad && data[len - 1] == n_pad {
                len -= 1;
                i += 1;
            }
        }
    }
    len
}

/// Formats a nonce the way C's `snprintf(buf, 16, "%ld", nonce)` would fill the 16-byte counter
/// block: decimal digits, at most 15 of them, then zeros.
fn nonce_block(nonce: i64) -> [u8; BLOCK_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    let text = nonce.to_string();
    let n = text.len().min(BLOCK_LEN - 1);
    block[..n].copy_from_slice(&text.as_bytes()[..n]);
    block
}

/// One end of an encrypted packet stream (C: `flySec_t`, made by `FlySecNew()`).
///
/// It holds the AES key, the current nonce, and a buffer of received bytes that haven't been
/// decoded yet.
pub struct Sec {
    /// AES-256 block cipher with the current key.
    cipher: Aes256,
    /// AES-CTR counter block for the packet being encrypted or decrypted.
    counter: [u8; BLOCK_LEN],
    /// The nonce. The counter is reset to this at the start of each packet.
    nonce: i64,
    /// Received bytes not decoded yet. Never longer than `stream_size`.
    stream: Vec<u8>,
    /// Maximum size of one packet, and of the receive buffer (a multiple of 16).
    stream_size: usize,
}

impl Sec {
    /// Makes a new `Sec` for packets of up to `max_packet_size` bytes (rounded up to a multiple of
    /// 16). Like the C code, it starts with a random key and a random nonce, so nothing decodes
    /// until [`Sec::key_set`] is called with a real key.
    pub fn new(max_packet_size: usize) -> Sec {
        let stream_size = max_packet_size.div_ceil(BLOCK_LEN) * BLOCK_LEN;
        let mut sec = Sec {
            cipher: Aes256::new_from_slice(&[0u8; KEY_LEN]).expect("32-byte key"),
            counter: [0u8; BLOCK_LEN],
            nonce: 0,
            stream: Vec::with_capacity(stream_size),
            stream_size,
        };
        sec.key_set(random_pwd().as_bytes());
        sec.nonce_new();
        sec
    }

    /// Sets the key from up to 32 bytes of key material, zero-filled (C: `FlySecKeySet()`).
    pub fn key_set(&mut self, key: &[u8]) {
        let mut key_bytes = [0u8; KEY_LEN];
        let n = key.len().min(KEY_LEN);
        key_bytes[..n].copy_from_slice(&key[..n]);
        self.cipher = Aes256::new_from_slice(&key_bytes).expect("32-byte key");
    }

    /// Returns the current nonce (C: `FlySecNonceGet()`).
    pub fn nonce(&self) -> i64 {
        self.nonce
    }

    /// Picks a new random nonce from 0 to 2^31 - 1, like C's `random()` (C: `FlySecNonceNew()`).
    pub fn nonce_new(&mut self) {
        self.nonce_set(crate::random_u31() as i64);
    }

    /// Sets the nonce, for example to the one received in a packet header (C: `FlySecNonceSet()`).
    pub fn nonce_set(&mut self, nonce: i64) {
        self.nonce = nonce;
        self.nonce_reset();
    }

    /// Resets the AES-CTR counter to the start value for the current nonce
    /// (C: `FlySecNonceReset()`).
    fn nonce_reset(&mut self) {
        self.counter = nonce_block(self.nonce);
    }

    /// Encrypts (or decrypts, it's the same in CTR mode) one 16-byte block in place, then moves
    /// the counter on by one (C: `AES_CTR_xcrypt_buffer()` on one block).
    fn ctr_xcrypt_block(&mut self, block: &mut [u8; BLOCK_LEN]) {
        let mut key_stream = aes::Block::from(self.counter);
        self.cipher.encrypt_block(&mut key_stream);
        for i in 0..BLOCK_LEN {
            block[i] ^= key_stream[i];
        }
        // increment the counter as a 128-bit big-endian number
        for i in (0..BLOCK_LEN).rev() {
            if self.counter[i] == 255 {
                self.counter[i] = 0;
            } else {
                self.counter[i] += 1;
                break;
            }
        }
    }

    /// Builds an encrypted packet from a plain-text header and data (C: `FlySecEncode()`).
    ///
    /// Returns `None` if the packet would be bigger than this `Sec`'s maximum packet size.
    /// The counter is reset from the current nonce first, so the result depends only on the key,
    /// the nonce, the header and the data.
    pub fn encode(&mut self, hdr: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let padded_len = data.len().div_ceil(BLOCK_LEN) * BLOCK_LEN;
        let total_len = PREAMBLE_SIZE + hdr.len() + padded_len;
        if total_len > self.stream_size {
            return None;
        }

        self.nonce_reset();
        let mut out = vec![0u8; PREAMBLE_SIZE];
        out.extend_from_slice(hdr);
        for chunk in data.chunks(BLOCK_LEN) {
            let mut padded = chunk.to_vec();
            pad(&mut padded);
            let mut block = [0u8; BLOCK_LEN];
            block.copy_from_slice(&padded);
            self.ctr_xcrypt_block(&mut block);
            out.extend_from_slice(&block);
        }

        let crc = crc16(&out[PREAMBLE_SIZE..]);
        out[0] = SYNC_BYTE;
        out[1] = VERSION_BYTE;
        out[2..4].copy_from_slice(&crc.to_be_bytes());
        out[4..6].copy_from_slice(&(total_len as u16).to_be_bytes());
        out[6..8].copy_from_slice(&(hdr.len() as u16).to_be_bytes());
        Some(out)
    }

    /// Maximum packet size, which is also the receive buffer size (C: `FlySecStreamSize()`).
    pub fn stream_size(&self) -> usize {
        self.stream_size
    }

    /// How many more bytes the receive buffer can take (C: `FlySecStreamLeft()`).
    pub fn stream_left(&self) -> usize {
        self.stream_size - self.stream.len()
    }

    /// The received bytes not decoded yet (C: `FlySecStreamPtr()` and `FlySecStreamLen()`).
    pub fn stream(&self) -> &[u8] {
        &self.stream
    }

    /// Adds received bytes to the stream, then drops any bad data from the front
    /// (C: `FlySecStreamFeed()`). It's all or nothing: returns `false` and adds nothing if the
    /// bytes don't fit. See [`Sec::stream_left`].
    pub fn feed(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() > self.stream_left() {
            return false;
        }
        self.stream.extend_from_slice(bytes);
        self.fuzz_remove();
        true
    }

    /// Looks at the front of the stream without changing it (C: `SecDecodePreamble()`).
    ///
    /// The checks are done in the same order as the C code, including one oddity: once 24 bytes
    /// are present, a complete packet with good lengths and a good CRC counts as ready even if
    /// the sync byte check failed. Matching this keeps stream resynchronisation identical.
    fn decode_preamble(&self) -> Preamble {
        let s = &self.stream;
        let mut result = Preamble::Incomplete;

        if !s.is_empty() {
            if s[0] != SYNC_BYTE || (s.len() >= 2 && s[1] != VERSION_BYTE) {
                result = Preamble::Fuzz;
            }
        }

        if s.len() >= PREAMBLE_SIZE + BLOCK_LEN {
            let crc = u16::from_be_bytes([s[2], s[3]]);
            let total_len = u16::from_be_bytes([s[4], s[5]]) as usize;
            let hdr_len = u16::from_be_bytes([s[6], s[7]]) as usize;

            if total_len <= hdr_len || total_len > self.stream_size || total_len > MAX_SIZE {
                result = Preamble::Fuzz;
            } else if total_len < PREAMBLE_SIZE + hdr_len + BLOCK_LEN {
                // encrypted data must always be at least 1 AES block
                result = Preamble::Fuzz;
            } else if s.len() >= total_len {
                if crc != crc16(&s[PREAMBLE_SIZE..total_len]) {
                    result = Preamble::Fuzz;
                } else {
                    result = Preamble::Ready(hdr_len, total_len);
                }
            }
        }

        result
    }

    /// Throws away bad bytes at the front of the stream until it starts with what could be a
    /// valid packet, or is empty (C: `SecFuzzRemove()`).
    fn fuzz_remove(&mut self) {
        while !self.stream.is_empty() {
            if self.decode_preamble() != Preamble::Fuzz {
                break;
            } else if self.stream.len() == 1 {
                self.stream.clear();
            } else {
                // look for the next sync byte; maybe a good packet starts there
                match self.stream[1..].iter().position(|&b| b == SYNC_BYTE) {
                    None => self.stream.clear(),
                    Some(i) => {
                        self.stream.drain(..i + 1);
                    }
                }
            }
        }
    }

    /// Decodes the first complete packet in the stream, if there is one (C: `FlySecDecode()`).
    ///
    /// `hdr_ok` is called with this `Sec` and the plain-text header before decrypting. It checks
    /// the header and may set the key and nonce to use (that is how the chat server picks the
    /// sender's password). If it returns `false`, the packet is dropped.
    ///
    /// The packet is removed from the stream whether or not it decoded. Returns the decrypted
    /// data with the padding removed, or `None` if no packet was ready or the header was
    /// rejected. Note that decrypting with the wrong key doesn't fail here; it just gives
    /// garbage, which the caller has to check for.
    pub fn decode(&mut self, hdr_ok: impl FnOnce(&mut Sec, &[u8]) -> bool) -> Option<Vec<u8>> {
        let mut preamble = self.decode_preamble();
        if preamble == Preamble::Fuzz {
            self.fuzz_remove();
            preamble = self.decode_preamble();
        }

        let Preamble::Ready(hdr_len, total_len) = preamble else {
            return None;
        };

        let data_start = PREAMBLE_SIZE + hdr_len;
        let data_len = total_len - data_start;
        let mut result = None;
        let hdr_valid = if !data_len.is_multiple_of(BLOCK_LEN) {
            false
        } else {
            // copy the header so hdr_ok can change the key while looking at it
            let hdr = self.stream[PREAMBLE_SIZE..data_start].to_vec();
            hdr_ok(self, &hdr)
        };

        if hdr_valid {
            self.nonce_reset();
            let mut out = Vec::with_capacity(data_len);
            for i in (0..data_len).step_by(BLOCK_LEN) {
                let mut block = [0u8; BLOCK_LEN];
                block.copy_from_slice(&self.stream[data_start + i..data_start + i + BLOCK_LEN]);
                self.ctr_xcrypt_block(&mut block);
                out.extend_from_slice(&block);
            }
            let len = pad_remove_len(&out);
            out.truncate(len);
            if !out.is_empty() {
                result = Some(out);
            }
        }

        // remove the packet from the stream
        self.stream.drain(..total_len);
        result
    }
}

/// Makes the random 11-character hex "password" a new `Sec` starts with, plus its NUL, as
/// `FlySecPwdRandom()` does with a 12-byte buffer.
fn random_pwd() -> String {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut pwd = String::new();
    for _ in 0..11 {
        pwd.push(HEX[(crate::random_u31() % 16) as usize] as char);
    }
    pwd.push('\0');
    pwd
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sec_with(key: &[u8], nonce: i64) -> Sec {
        let mut sec = Sec::new(crate::CHAT_SEC_PACKET_SIZE);
        sec.key_set(key);
        sec.nonce_set(nonce);
        sec
    }

    #[test]
    fn pad_and_unpad() {
        let mut v = b"abc".to_vec();
        assert_eq!(pad(&mut v), 16);
        assert_eq!(v[3..], [13u8; 13]);
        assert_eq!(pad_remove_len(&v), 3);
        let mut full = vec![b'x'; 16];
        assert_eq!(pad(&mut full), 16);
        assert_eq!(pad_remove_len(&full), 16);
    }

    #[test]
    fn nonce_block_is_ascii() {
        assert_eq!(&nonce_block(1234)[..5], b"1234\0");
        assert_eq!(nonce_block(0)[0], b'0');
    }

    #[test]
    fn aes256_ctr_known_answer() {
        // NIST SP 800-38A F.5.5 CTR-AES256.Encrypt, first block
        let key: [u8; 32] = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let mut sec = sec_with(&key, 0);
        sec.counter = [
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd,
            0xfe, 0xff,
        ];
        let mut block = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        sec.ctr_xcrypt_block(&mut block);
        assert_eq!(
            block,
            [
                0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3,
                0xd2, 0x28
            ]
        );
        // counter wrapped from ...ff to ...00 with carry
        assert_eq!(sec.counter[15], 0x00);
        assert_eq!(sec.counter[14], 0xff);
    }

    #[test]
    fn encode_decode_round_trip() {
        let mut tx = sec_with(b"cats\0", 42);
        let packet = tx
            .encode(b"alicia,42,", b"alicia,:login,alicia cats\0")
            .unwrap();
        assert_eq!(packet[0], 0xfe);
        assert_eq!(packet[1], 0x01);
        assert_eq!(
            u16::from_be_bytes([packet[4], packet[5]]) as usize,
            packet.len()
        );
        assert_eq!(u16::from_be_bytes([packet[6], packet[7]]), 10);
        assert_eq!(packet.len(), 8 + 10 + 32);

        let mut rx = sec_with(b"cats\0", 0);
        assert!(rx.feed(&packet));
        let data = rx
            .decode(|sec, hdr| {
                assert_eq!(hdr, b"alicia,42,");
                sec.nonce_set(42);
                true
            })
            .unwrap();
        assert_eq!(data, b"alicia,:login,alicia cats\0");
        assert!(rx.stream().is_empty());
    }

    #[test]
    fn partial_packets_and_fuzz() {
        let mut tx = sec_with(b"k\0", 7);
        let p1 = tx.encode(b"h,7,", b"first\0").unwrap();
        let p2 = tx.encode(b"h,7,", b"second\0").unwrap();
        let mut rx = sec_with(b"k\0", 7);
        // garbage, then the first packet split in two, then the second
        assert!(rx.feed(b"\x00junk\xfe"));
        assert!(rx.feed(&p1[..5]));
        assert!(rx.decode(|_, _| true).is_none());
        assert!(rx.feed(&p1[5..]));
        assert!(rx.feed(&p2));
        assert_eq!(rx.decode(|_, _| true).unwrap(), b"first\0");
        assert_eq!(rx.decode(|_, _| true).unwrap(), b"second\0");
        assert!(rx.decode(|_, _| true).is_none());
    }

    #[test]
    fn bad_crc_is_dropped() {
        let mut tx = sec_with(b"k\0", 7);
        let mut p = tx.encode(b"h,7,", b"hello\0").unwrap();
        let last = p.len() - 1;
        p[last] ^= 1;
        let mut rx = sec_with(b"k\0", 7);
        rx.feed(&p);
        assert!(rx.decode(|_, _| true).is_none());
        assert!(rx.stream().is_empty());
    }

    #[test]
    fn rejected_header_drops_packet() {
        let mut tx = sec_with(b"k\0", 7);
        let p = tx.encode(b"h,7,", b"hello\0").unwrap();
        let mut rx = sec_with(b"k\0", 7);
        rx.feed(&p);
        assert!(rx.decode(|_, _| false).is_none());
        assert!(rx.stream().is_empty());
    }

    #[test]
    fn too_big_to_encode() {
        let mut tx = sec_with(b"k\0", 7);
        assert!(tx.encode(b"h,7,", &[b'a'; 300]).is_none());
    }
}
