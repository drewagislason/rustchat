//! The chat security layer, ported from `flychat/lib/flychatsec.c`.
//!
//! [`ChatSec`] wraps a [`Sec`] (see [`crate::sec`] for the byte layout) and adds what the chat
//! programs need on top of it:
//!
//! - **The header.** Every packet's plain-text header is `user,nonce,`, for example
//!   `drew,1804289383,`. The nonce is a decimal number from 0 to 2^31 - 1.
//! - **Keys from passwords.** The AES key is the user's password plus its NUL (see
//!   [`ChatSec::pwd_set`]).
//! - **Identity verification.** When the server receives a packet from a new user name, it looks
//!   up that user's password and uses it as the key. A sender who doesn't know the password
//!   produces garbage when decrypted. The receiver checks that the first decrypted byte is
//!   printable ASCII and drops the packet with an `ALERT!` message if not. (Like the C code, only
//!   the first byte is checked, so roughly one bad packet in three gets through as garbage text,
//!   which then fails to parse as a command from a known user.) Packets naming an unknown user
//!   are dropped silently.
//! - **Nonces.** The client picks a random nonce when it logs in. The receiver always switches
//!   to the nonce in the header of the last packet it received, and uses that nonce for its
//!   replies, so the server answers each client with the client's own nonce.
//! - **Socket I/O.** [`ChatSec::send`] encrypts and writes one packet. [`ChatSec::receive`] reads
//!   whatever bytes are waiting on a non-blocking socket and returns at most one decoded packet
//!   per call, like `FlyChatSecReceive()`.
//!
//! Packets carry C strings: the data sent always ends with a NUL byte, which the receiver strips.

use crate::sec::Sec;
use crate::strs;
use crate::{CHAT_NAME_SIZE, CHAT_SEC_NONCE_SIZE, CHAT_SEC_PACKET_SIZE};
use std::io::{ErrorKind, Read, Write};

/// What one call to [`ChatSec::receive`] produced (C: the return value of
/// `FlyChatSecReceive()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recv {
    /// A packet was decoded. `len` is the decrypted length including the NUL (and any bytes
    /// after it), as the C code reports it in verbose output.
    Packet {
        /// The packet text, up to the first NUL.
        text: String,
        /// Decrypted data length in bytes.
        len: usize,
    },
    /// Bytes arrived and were buffered, but no complete packet is ready yet. The C code returns
    /// `FLY_SOCK_NO_DATA` for this too; the server uses the difference to know it was busy.
    Fed,
    /// Nothing to do: no packet ready and nothing read (C: `FLY_SOCK_NO_DATA`).
    NoData,
    /// The other side closed the connection (C: `FLY_SOCK_DISCONNECT`).
    Disconnected,
    /// A socket error. On a non-blocking socket "would block" is reported this way too, as in C
    /// (C: `FLY_SOCK_ERR`). Callers just try again later.
    Error,
}

/// Looks up a user's password from a user name, or returns `None` if there is no such user.
/// The server passes one to [`ChatSec::receive`]; the client passes `None` because its key is
/// fixed once it logs in.
pub type PwdLookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// Security state for one connection (C: `flyChatSec_t`).
pub struct ChatSec {
    /// Packet encryption and the receive buffer.
    sec: Sec,
    /// User name put in the header of outgoing packets. On the server this follows the name in
    /// the last packet received.
    name: String,
    /// True when the key must be looked up again because the user name changed.
    need_pwd: bool,
}

impl Default for ChatSec {
    fn default() -> Self {
        ChatSec::new()
    }
}

impl ChatSec {
    /// Makes the security state for a new connection (C: `FlyChatSecNew()`). It starts with a
    /// random key, so nothing decodes until a password is set or looked up.
    pub fn new() -> ChatSec {
        ChatSec {
            sec: Sec::new(CHAT_SEC_PACKET_SIZE),
            name: String::new(),
            need_pwd: true,
        }
    }

    /// The user name used in outgoing headers.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Sets the user name used in outgoing headers (C: `FlyChatSecUserSet()`). Names are cut to
    /// 31 bytes like the C buffer.
    pub fn user_set(&mut self, name: &str) {
        self.name = strs::zcpy(name, CHAT_NAME_SIZE);
    }

    /// Sets the key from a password (C: `FlyChatSecPwdSet()`). The key material is the password
    /// bytes plus the terminating NUL, as the C code passes `strlen(pwd) + 1` bytes.
    pub fn pwd_set(&mut self, pwd: &str) {
        let mut key = pwd.as_bytes().to_vec();
        key.push(0);
        self.sec.key_set(&key);
    }

    /// Picks a new random nonce (C: `FlyChatSecNonceNew()`). The client does this at login.
    pub fn nonce_new(&mut self) {
        self.sec.nonce_new();
    }

    /// The current nonce.
    pub fn nonce(&self) -> i64 {
        self.sec.nonce()
    }

    /// Sets the nonce from its decimal text (C: `FlyChatSecNonceSet()`).
    pub fn nonce_set(&mut self, nonce: &str) {
        self.sec.nonce_set(parse_long(nonce.as_bytes()));
    }

    /// Encrypts `data` and builds the packet bytes without sending them. `data` should end with
    /// a NUL, as all chat packets do. Returns `None` if the packet is too big.
    pub fn encode(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let hdr = format!("{},{},", self.name, self.sec.nonce());
        self.sec.encode(hdr.as_bytes(), data)
    }

    /// Encrypts `data` and writes it as one packet (C: `FlyChatSecSend()`).
    ///
    /// Returns the number of bytes written, 0 if the packet was too big to encode (nothing is
    /// sent, as in C), or -1 on a socket error.
    pub fn send(&mut self, w: &mut impl Write, data: &[u8]) -> i32 {
        let Some(packet) = self.encode(data) else {
            return 0;
        };
        let result = match w.write_all(&packet) {
            Ok(()) => packet.len() as i32,
            Err(_) => -1,
        };
        if crate::verbose() {
            println!("FlySockSend(len {result})");
            print!("{}", strs::dump(&packet));
        }
        result
    }

    /// Sends a text packet: `text` plus the NUL terminator. See [`ChatSec::send`].
    pub fn send_str(&mut self, w: &mut impl Write, text: &str) -> i32 {
        let mut data = text.as_bytes().to_vec();
        data.push(0);
        self.send(w, &data)
    }

    /// Tries to receive one packet (C: `FlyChatSecReceive()`).
    ///
    /// First it tries to decode a packet already in the buffer. If there isn't one, it reads
    /// whatever is waiting on the socket into the buffer and returns [`Recv::Fed`] (the new
    /// bytes are decoded on the next call, as in C). `r` should be a non-blocking socket.
    ///
    /// `pwd_lookup` is used by the server to find the key for the user named in the header.
    pub fn receive(&mut self, r: &mut impl Read, pwd_lookup: Option<PwdLookup>) -> Recv {
        let mut result = Recv::NoData;

        // Split the borrow: `sec` is handed to decode() while the header check needs the name.
        let name = &mut self.name;
        let need_pwd = &mut self.need_pwd;
        let decoded = self
            .sec
            .decode(|sec, hdr| process_hdr(sec, hdr, name, need_pwd, pwd_lookup));

        if let Some(data) = decoded {
            let text = strs::from_c_bytes(&data);
            if crate::verbose() {
                let stream = self.sec.stream();
                println!(
                    "decoded dataLen {}: `{}`, streamLen {}, pStream {:p}, pStream {:02x}",
                    data.len(),
                    text,
                    stream.len(),
                    stream.as_ptr(),
                    stream.first().copied().unwrap_or(0)
                );
            }
            // If the key was wrong, the data is garbage. Like the C code, only check the first
            // byte (see the module docs).
            if !(b' '..=b'~').contains(&data[0]) {
                println!("ALERT! packet failed to decrypt properly (bad key?)");
                print!("{}", strs::dump(&data));
            } else {
                result = Recv::Packet {
                    text,
                    len: data.len(),
                };
            }
        }

        if result == Recv::NoData {
            let max_len = self.sec.stream_left().min(CHAT_SEC_PACKET_SIZE);
            if max_len == 0 {
                // C's FlySockReceive() refuses a zero-length read and returns an error
                return Recv::Error;
            }
            let mut buf = vec![0u8; max_len];
            result = match r.read(&mut buf) {
                Ok(0) => Recv::Disconnected,
                Ok(n) => {
                    if crate::verbose() {
                        println!("FlySockReceive(len {n}, maxLen {max_len})");
                        print!("{}", strs::dump(&buf[..n]));
                    }
                    if !self.sec.feed(&buf[..n]) {
                        println!("ALERT! FlySecStreamFeed failed! {n} bytes");
                        print!("{}", strs::dump(self.sec.stream()));
                    }
                    Recv::Fed
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => Recv::Error,
                Err(_) => Recv::Error,
            };
        }

        result
    }
}

/// Parses leading decimal digits like C's `sscanf("%ld")` would for the digits the header check
/// allows. Saturates instead of overflowing.
fn parse_long(text: &[u8]) -> i64 {
    let mut value: i64 = 0;
    for &b in text.iter().take_while(|b| b.is_ascii_digit()) {
        value = value.saturating_mul(10).saturating_add((b - b'0') as i64);
    }
    value
}

/// Checks the `user,nonce,` header of a received packet and sets up the key and nonce to decode
/// it with (C: `ChatSecProcessHdr()`).
///
/// - The user name must be 1 to 31 printable characters and not start with a comma.
/// - The nonce must start with a digit and be under 16 characters.
/// - If the user name differs from the last one, the password is looked up again with
///   `pwd_lookup` (server only). An unknown user makes the header invalid.
///
/// Returns `true` if the packet should be decrypted.
fn process_hdr(
    sec: &mut Sec,
    hdr: &[u8],
    name: &mut String,
    need_pwd: &mut bool,
    pwd_lookup: Option<PwdLookup>,
) -> bool {
    let mut hdr_ok = false;
    let mut nonce = 0;

    // pattern "username,nonce,"
    let mut rest: Option<&[u8]> = None;
    if hdr.len() > 1 && hdr[0] != b',' && hdr[0] > b' ' && hdr[0] <= b'~' {
        if let Some(comma) = hdr.iter().position(|&b| b == b',') {
            let name_len = comma;
            if name_len < CHAT_NAME_SIZE {
                // C uses strncmp(stored, hdr, nameLen), which only compares the first nameLen
                // characters, so a stored name that merely starts with the header name counts
                // as the same name.
                let mut stored = name.as_bytes().to_vec();
                stored.resize(name_len.max(stored.len()), 0);
                if stored[..name_len] != hdr[..name_len] {
                    *name = String::from_utf8_lossy(&hdr[..name_len]).into_owned();
                    *need_pwd = true;
                }
                rest = Some(&hdr[comma + 1..]);
            }
        }
    }

    // verify the nonce is OK
    if let Some(rest) = rest {
        if rest.len() > 1 {
            if let Some(comma) = rest.iter().position(|&b| b == b',') {
                if rest[0].is_ascii_digit() && comma < CHAT_SEC_NONCE_SIZE {
                    nonce = parse_long(&rest[..comma]);
                    hdr_ok = true;
                }
            }
        }
    }

    // look up the password only when the user changed (server only)
    if hdr_ok && *need_pwd {
        if let Some(lookup) = pwd_lookup {
            match lookup(name) {
                Some(pwd) => {
                    let mut key = pwd.into_bytes();
                    key.push(0);
                    sec.key_set(&key);
                    *need_pwd = false;
                }
                None => hdr_ok = false,
            }
        }
    }

    if hdr_ok {
        sec.nonce_set(nonce);
    }
    hdr_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that hands out pre-loaded bytes, then reports "would block".
    struct FakeSocket {
        data: Vec<u8>,
    }

    impl Read for FakeSocket {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.data.is_empty() {
                return Err(ErrorKind::WouldBlock.into());
            }
            let n = buf.len().min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data.drain(..n);
            Ok(n)
        }
    }

    fn client(name: &str, pwd: &str) -> ChatSec {
        let mut c = ChatSec::new();
        c.user_set(name);
        c.pwd_set(pwd);
        c.nonce_new();
        c
    }

    fn lookup(name: &str) -> Option<String> {
        match name {
            "drew" => Some("portimer".to_string()),
            "alicia" => Some("cats".to_string()),
            _ => None,
        }
    }

    /// Feeds `bytes` to `rx` and returns the first non-Fed result.
    fn receive_all(rx: &mut ChatSec, bytes: Vec<u8>, pwd: Option<PwdLookup>) -> Recv {
        let mut sock = FakeSocket { data: bytes };
        loop {
            match rx.receive(&mut sock, pwd) {
                Recv::Fed => continue,
                other => return other,
            }
        }
    }

    /// Packets made by the C code (`FlySecEncode()` from flylibc, built with clang) for the
    /// same key, nonce, header and data. The Rust encoder must produce the same bytes.
    #[test]
    fn matches_c_test_vectors() {
        let vectors = [
            (
                "alicia",
                "cats",
                "1234",
                "alicia,:login,alicia cats",
                "fe0104220034000c616c696369612c313233342c7294cbdb2356c621199c471d62315cdbb8af\
                 cfc263528057379bea3d7177922a",
            ),
            (
                "drew",
                "portimer",
                "1804289383",
                "drew,:msg,#birds 0123456789abcdefghijklmnopqrstuvwxyz the quick brown fox jumps",
                "fe0163d900680010647265772c313830343238393338332c0f0fc89370084bef7f868bae1159\
                 caeb290984cbf51733ae51f4e05732e4149f2851ad4ab02b50baf9a10764cc10864883e6792b\
                 d695c8192fc32e2e4be1a888dc5b8997ac334973a8b9de725a09e45e",
            ),
        ];
        for (name, pwd, nonce, text, hex) in vectors {
            let mut c = ChatSec::new();
            c.user_set(name);
            c.pwd_set(pwd);
            c.nonce_set(nonce);
            let mut data = text.as_bytes().to_vec();
            data.push(0);
            let packet = c.encode(&data).unwrap();
            let got: String = packet.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(got, hex);

            // and the server side decodes the C packet
            let mut server = ChatSec::new();
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            let lookup_pwd = |n: &str| (n == name).then(|| pwd.to_string());
            let got = receive_all(&mut server, bytes, Some(&lookup_pwd));
            assert!(matches!(got, Recv::Packet { text: ref t, .. } if t == text));
        }
    }

    #[test]
    fn header_format() {
        let mut c = client("drew", "portimer");
        c.sec.nonce_set(1804289383);
        let packet = c.encode(b"drew,:whoami,\0").unwrap();
        assert_eq!(&packet[8..24], b"drew,1804289383,");
    }

    #[test]
    fn server_verifies_identity() {
        let mut c = client("alicia", "cats");
        let mut out = Vec::new();
        assert!(c.send_str(&mut out, "alicia,:login,alicia cats") > 0);

        let mut server = ChatSec::new();
        let got = receive_all(&mut server, out, Some(&lookup));
        assert_eq!(
            got,
            Recv::Packet {
                text: "alicia,:login,alicia cats".to_string(),
                len: 26
            }
        );
        // the server now answers with the client's name and nonce
        assert_eq!(server.name(), "alicia");
        assert_eq!(server.nonce(), c.nonce());
        let mut reply = Vec::new();
        server.send_str(&mut reply, "alicia,:login,200 OK");
        let got = receive_all(&mut c, reply, None);
        assert!(matches!(got, Recv::Packet { ref text, .. } if text == "alicia,:login,200 OK"));
    }

    #[test]
    fn unknown_user_is_dropped() {
        let mut c = client("mallory", "x");
        let mut out = Vec::new();
        c.send_str(&mut out, "mallory,:login,mallory x");
        let mut server = ChatSec::new();
        assert_eq!(receive_all(&mut server, out, Some(&lookup)), Recv::Error);
    }

    #[test]
    fn wrong_password_never_yields_the_packet() {
        // With a wrong key the plain text can't come out. (It's either dropped with an ALERT,
        // or garbage that starts with a printable byte.)
        let mut c = client("drew", "wrong");
        let mut out = Vec::new();
        c.send_str(&mut out, "drew,:login,drew wrong");
        let mut server = ChatSec::new();
        match receive_all(&mut server, out, Some(&lookup)) {
            Recv::Packet { text, .. } => assert_ne!(text, "drew,:login,drew wrong"),
            other => assert_eq!(other, Recv::Error),
        }
    }

    #[test]
    fn bad_headers_rejected() {
        let mut sec = Sec::new(CHAT_SEC_PACKET_SIZE);
        let mut name = String::new();
        let mut need = true;
        for hdr in [
            &b",1,"[..],
            b"drew,x1,",
            b"drew,",
            b"drew,12345678901234567,",
            b"d",
        ] {
            assert!(!process_hdr(&mut sec, hdr, &mut name, &mut need, None));
        }
        assert!(process_hdr(
            &mut sec,
            b"drew,77,",
            &mut name,
            &mut need,
            None
        ));
        assert_eq!(sec.nonce(), 77);
        assert_eq!(name, "drew");
    }
}
