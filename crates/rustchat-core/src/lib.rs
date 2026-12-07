//! Shared code for `rustchat` (the client) and `rustserver` (the server).
//!
//! This crate is a Rust port of the code that the C programs `flychat` and `flyserver` share
//! (`flychat/lib/` plus the parts of `flylibc` they use). Both binaries link it, so the client
//! and server can never disagree about the wire format.
//!
//! # Modules
//!
//! | Module      | C original                         | Role                                          |
//! | ----------- | ---------------------------------- | --------------------------------------------- |
//! | [`sec`]     | `flylibc/lib/FlySec.c`, `FlyAes.c` | Encrypted packet framing (AES-256-CTR, CRC)   |
//! | [`chatsec`] | `flychat/lib/flychatsec.c`         | Chat security layer: `user,nonce,` header,    |
//! |             |                                    | password keys, socket send/receive            |
//! | [`cmd`]     | `flychat/lib/flychatcmd.c`         | Command table and `user,:cmd,content` parsing |
//! | [`yaml`]    | `flychatyaml.c`, `flychatyamlserv.c` | Config, user and topic files              |
//! | [`strs`]    | parts of `flylibc/lib/FlyStr*.c`   | C-style string helpers (args, truncation)     |
//!
//! # How the pieces fit
//!
//! A chat message starts as a plain text packet such as `drew,:msg,#birds hello`. The
//! [`cmd`] module builds and parses these. Before going on the TCP socket, [`chatsec::ChatSec`]
//! adds a `drew,1234567,` header (user name and nonce) and hands both to [`sec::Sec`], which
//! encrypts the packet with a key made from the user's password and frames it with a sync byte,
//! lengths and a CRC. The receiver does the reverse. The server looks up the password from the
//! user name in the header, so a packet only decrypts if the sender knows that user's password.
//! That is how identity is verified. See [`sec`] for the exact byte layout.
//!
//! Everything here is byte-for-byte compatible with the C code, so `rustchat` can talk to
//! `flyserver` and `flychat` can talk to `rustserver`.
#![warn(missing_docs)]
// Nested `if` blocks are kept on purpose: they follow the original C code line for line, which
// is easier to check against flychat than the collapsed `if a && let Some(b) = ...` form.
#![allow(clippy::collapsible_if)]

pub mod chatsec;
pub mod cmd;
pub mod sec;
pub mod strs;
pub mod yaml;

use std::sync::atomic::{AtomicBool, Ordering};

/// Version of the workspace, shared by rustchat and rustserver.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default host the client connects to and the server listens on (C: `CHAT_HOST`).
pub const CHAT_HOST: &str = "127.0.0.1";

/// Default TCP port (C: `CHAT_PORT`).
pub const CHAT_PORT: &str = "4242";

/// Size of the C buffer holding a port string, so a port is at most 5 characters
/// (C: `CHAT_PORT_SIZE`).
pub const CHAT_PORT_SIZE: usize = 6;

/// Size of the C buffer holding a host string (C: `FLY_SOCK_ADDRSTRLEN`).
pub const CHAT_HOST_SIZE: usize = 46;

/// Size of the C buffer for a message line or a description, including the NUL, so the text is
/// at most 141 bytes (C: `CHAT_MSG_SIZE`).
pub const CHAT_MSG_SIZE: usize = 142;

/// Size of the C buffer for a `:cmd`, including the NUL (C: `CHAT_CMD_SIZE`).
pub const CHAT_CMD_SIZE: usize = 12;

/// Size of the C buffer for a user or topic name, including the NUL (C: `CHAT_NAME_SIZE`).
pub const CHAT_NAME_SIZE: usize = 32;

/// Size of the C buffer for a password, including the NUL (C: `CHAT_PWD_SIZE`).
pub const CHAT_PWD_SIZE: usize = 32;

/// Size of the C buffer for a whole `user,:cmd,content` packet, including the NUL
/// (C: `CHAT_PACKET_SIZE`).
pub const CHAT_PACKET_SIZE: usize = CHAT_NAME_SIZE + CHAT_CMD_SIZE + CHAT_MSG_SIZE;

/// Size of the nonce text buffer in the security header (C: `CHAT_SEC_NONCE_SIZE`).
pub const CHAT_SEC_NONCE_SIZE: usize = 16;

/// Size of the security header buffer `user,nonce,` (C: `CHAT_SEC_HDR_SIZE`).
pub const CHAT_SEC_HDR_SIZE: usize = CHAT_NAME_SIZE + CHAT_SEC_NONCE_SIZE;

/// Largest encrypted packet, before rounding up to the AES block size
/// (C: `CHAT_SEC_PACKET_SIZE`). Both sides must use the same value, because a receiver throws
/// away any packet bigger than its stream buffer.
pub const CHAT_SEC_PACKET_SIZE: usize = 24 + CHAT_SEC_HDR_SIZE + CHAT_PACKET_SIZE;

/// Maximum number of topics the server holds (C: `CHAT_TOPICS_MAX`). This is also the maximum
/// number of topics one user can follow.
pub const CHAT_TOPICS_MAX: usize = 32;

/// Maximum number of users the server holds (C: `CHAT_USER_MAX`).
pub const CHAT_USER_MAX: usize = 32;

/// Maximum number of simultaneous connections to the server (C: `CHAT_CONNECTION_MAX`).
pub const CHAT_CONNECTION_MAX: usize = 32;

/// Reply content for a command that worked.
pub const CHAT_SZ_STATUS_OK: &str = "200 OK";

/// Reply content for a command that failed (bad topic, bad parameter, not allowed...).
pub const CHAT_SZ_STATUS_NOT_FOUND: &str = "404 NOT FOUND";

/// Reply content when the server ran out of room (users, topics, follows).
pub const CHAT_SZ_STATUS_FULL: &str = "507 INSUFFICIENT STORAGE";

/// Socket type number printed at startup for IPv4 TCP (C: `FLY_SOCK_TYPE_IPV4_TCP`).
pub const SOCK_TYPE_IPV4_TCP: u32 = 1;

/// Socket type number printed at startup for IPv6 TCP (C: `FLY_SOCK_TYPE_IPV6_TCP`).
pub const SOCK_TYPE_IPV6_TCP: u32 = 3;

/// Set by `-v`. Turns on the same debug printing the C code does with `m_fVerbose`.
static VERBOSE: AtomicBool = AtomicBool::new(false);

/// Returns `true` if verbose (debug) printing is on. See [`set_verbose`].
pub fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

/// Turns verbose (debug) printing on or off. The `-v` command-line option calls this.
pub fn set_verbose(on: bool) {
    VERBOSE.store(on, Ordering::Relaxed);
}

/// Returns the socket type number for a host, as the C programs print it at startup: a host
/// containing `:` is IPv6, anything else is IPv4.
///
/// # Examples
///
/// ```
/// use rustchat_core::{sock_type_for_host, SOCK_TYPE_IPV4_TCP, SOCK_TYPE_IPV6_TCP};
/// assert_eq!(sock_type_for_host("127.0.0.1"), SOCK_TYPE_IPV4_TCP);
/// assert_eq!(sock_type_for_host("::1"), SOCK_TYPE_IPV6_TCP);
/// ```
pub fn sock_type_for_host(host: &str) -> u32 {
    if host.contains(':') {
        SOCK_TYPE_IPV6_TCP
    } else {
        SOCK_TYPE_IPV4_TCP
    }
}

/// Looks up `host` and `port` the way the C code's `getaddrinfo()` call does: only addresses of
/// the family chosen by [`sock_type_for_host`] are kept, and the first one wins.
///
/// Returns `None` if the port is not a number or the host can't be resolved. (C's
/// `getaddrinfo()` also accepts service names like `http` for the port. That is not supported
/// here.)
pub fn resolve(host: &str, port: &str) -> Option<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let port: u16 = port.parse().ok()?;
    let want_v6 = sock_type_for_host(host) == SOCK_TYPE_IPV6_TCP;
    let addrs = (host, port).to_socket_addrs().ok()?;
    addrs.into_iter().find(|a| a.is_ipv6() == want_v6)
}

/// Returns a random number from 0 to 2^31 - 1, like C's `random()`.
///
/// This is used for nonces and the throw-away key a new connection starts with. It doesn't need
/// to be cryptographically strong (the C code uses `random()` seeded with the time), so it uses
/// the standard library's randomly keyed hasher instead of adding a dependency.
pub fn random_u31() -> u32 {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::AtomicU64;
    use std::time::{SystemTime, UNIX_EPOCH};

    // A counter makes each call different even within the same nanosecond.
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hasher.write_u128(now);
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    (hasher.finish() & 0x7fff_ffff) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_not_empty() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn sizes_match_c() {
        assert_eq!(CHAT_PACKET_SIZE, 186);
        assert_eq!(CHAT_SEC_PACKET_SIZE, 258);
    }

    #[test]
    fn random_is_31_bits() {
        for _ in 0..1000 {
            assert!(random_u31() <= 0x7fff_ffff);
        }
    }
}
