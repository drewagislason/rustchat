//! `rustchat`: the chat client. A Rust port of `flychat` from
//! <https://github.com/drewagislason/flychat>.
//!
//! It connects to a `rustserver` or a C `flyserver`, and lets you send one-line messages to
//! `#topics` and `@users`.
//!
//! ```text
//! rustchat [host] [-p#]
//!
//! host   e.g. ::1 or 172.16.14.214
//! -p#    e.g. -p4242
//! -v     verbose
//! ```
//!
//! The host and port default to `127.0.0.1` and `4242`, or what `rustchat.yaml` in the current
//! directory says. After a successful session they are saved back to `rustchat.yaml`.
//!
//! # Modules
//!
//! - `main.rs` (this file): command line and startup.
//! - [`client`]: building and showing packets, and the main loop.
//! - [`prompt`]: the line editor.
//! - [`term`]: raw keyboard input.
#![warn(missing_docs)]
// Nested `if` blocks are kept on purpose: they follow the original C code line for line, which
// is easier to check against flychat than the collapsed `if a && let Some(b) = ...` form.
#![allow(clippy::collapsible_if)]

mod client;
mod prompt;
mod term;

use client::ChatState;
use rustchat_core::{strs, yaml};

/// The `--help` text; `{}` is the program name as typed (C: `m_szHelp`).
fn help(argv0: &str) -> String {
    format!(
        "{argv0} [host] [-p#]\n\
         \n\
         host   e.g. ::1 or 172.16.14.214\n\
         -p#    e.g. -p4242\n\
         -v     verbose\n\
         \n"
    )
}

/// Parses the command line (C: `ParseCmdline()`). Returns the host and port given, if any, or
/// `None` after printing the help or an error.
fn parse_cmdline(args: &[String]) -> Option<(Option<String>, Option<String>)> {
    let mut host = None;
    let mut port = None;
    for arg in args.iter().skip(1) {
        if arg.starts_with('-') {
            if arg == "--help" {
                print!(
                    "{}",
                    help(args.first().map(|s| s.as_str()).unwrap_or("rustchat"))
                );
                return None;
            } else if let Some(p) = arg.strip_prefix("-p") {
                port = Some(p.to_string());
            } else if arg == "-v" {
                rustchat_core::set_verbose(true);
            } else {
                println!("bad parameter '{arg}'");
                return None;
            }
        } else {
            host = Some(arg.clone());
        }
    }
    Some((host, port))
}

/// Starts the client (C: `main()` in `flychat.c`).
fn main() {
    let mut host = rustchat_core::CHAT_HOST.to_string();
    let mut port = rustchat_core::CHAT_PORT.to_string();
    let mut ret = 1;

    // load config data from the YAML file
    yaml::chat_load(yaml::CHAT_FILE, &mut host, &mut port);

    let args: Vec<String> = std::env::args().collect();
    if let Some((new_host, new_port)) = parse_cmdline(&args) {
        if let Some(h) = new_host {
            host = strs::zcpy(&h, rustchat_core::CHAT_HOST_SIZE);
        }
        if let Some(p) = new_port {
            port = strs::zcpy(&p, rustchat_core::CHAT_PORT_SIZE);
        }
        println!(
            "\nHost {}, port {}, type {}",
            host,
            port,
            rustchat_core::sock_type_for_host(&host)
        );
        let mut state = ChatState::new(&host, &port);
        ret = client::chat_client(&mut state);
    }

    // save config data to the YAML file (but only if we connected to the server)
    if ret == 0 {
        yaml::chat_save(yaml::CHAT_FILE, &host, &port);
    }

    term::raw_disable();
    std::process::exit(ret);
}
