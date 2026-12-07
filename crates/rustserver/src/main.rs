//! `rustserver`: the chat server. A Rust port of `flyserver` from
//! <https://github.com/drewagislason/flychat>.
//!
//! The server keeps track of users, topics and passwords, and passes messages between the
//! logged-in clients. It works with both `rustchat` and the C `flychat` client.
//!
//! ```text
//! rustserver [host] [-p#]
//!
//! host   e.g. 192.168.4.20 or ::1
//! -p#    port e.g. -p4242
//! -v     verbose
//! ```
//!
//! On startup it reads `rusttopics.yaml`, `rustusers.yaml` and `rustchat.yaml` from the current
//! directory (see [`rustchat_core::yaml`]). The host and port on the command line override the
//! ones in `rustchat.yaml`. Press Ctrl-C and answer `y` to quit; the YAML files are saved first.
//!
//! # Modules
//!
//! - `main.rs` (this file): command line, Ctrl-C handling and startup.
//! - [`server`]: server state (users, topics, connections), the main loop and packet handling.
//! - [`commands`]: one function per chat command (`:login`, `:msg`, ...).
#![warn(missing_docs)]
// Nested `if` blocks are kept on purpose: they follow the original C code line for line, which
// is easier to check against flychat than the collapsed `if a && let Some(b) = ...` form.
#![allow(clippy::collapsible_if)]

mod commands;
mod server;

use rustchat_core::{strs, yaml};
use server::Server;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

/// The `--help` text (C: `m_szFlyChatHelp`).
const HELP: &str = "rustserver [host] [-p#]\n\
                    \n\
                    host   e.g. 192.168.4.20 or ::1\n\
                    -p#    port e.g. -p4242\n\
                    -v     verbose\n\
                    \n";

/// Set by the SIGINT handler, checked and cleared by the main loop.
static CTRL_C: AtomicBool = AtomicBool::new(false);

/// SIGINT handler. It only sets a flag, which is all a signal handler can safely do; the main
/// loop then asks whether to quit (see [`check_ctrl_c`]). The C code asks from inside its
/// handler; the result on screen is the same.
extern "C" fn on_sigint(_sig: libc::c_int) {
    CTRL_C.store(true, Ordering::SeqCst);
}

/// Installs (or re-installs) the SIGINT handler.
fn sigint_catch() {
    // SAFETY: `on_sigint` is an `extern "C"` function that only stores to an atomic, which is
    // async-signal-safe. `signal()` exists on both macOS and Linux.
    unsafe {
        libc::signal(libc::SIGINT, on_sigint as *const () as libc::sighandler_t);
    }
}

/// Ignores SIGINT while the "really quit?" question is on screen, like the C handler does.
fn sigint_ignore() {
    // SAFETY: setting a signal to SIG_IGN has no Rust-side requirements.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }
}

/// Reads one byte from stdin like C's `getchar()`, or `None` at end of file.
fn getchar() -> Option<u8> {
    let mut byte = [0u8; 1];
    match std::io::stdin().lock().read(&mut byte) {
        Ok(1) => Some(byte[0]),
        _ => None,
    }
}

/// If Ctrl-C was pressed, asks whether to quit (C: `INThandler()`). Answering `y` saves the YAML
/// files and exits; anything else carries on. Called from the server's main loop.
pub fn check_ctrl_c(server: &Server) {
    if !CTRL_C.swap(false, Ordering::SeqCst) {
        return;
    }
    sigint_ignore();
    print!("\nDetected Ctrl-C. Do you really want to quit? [y/n] ");
    let _ = std::io::stdout().flush();
    let c = getchar();
    if c == Some(b'y') || c == Some(b'Y') {
        println!();
        server.save_yaml();
        std::process::exit(0);
    }
    sigint_catch();
    getchar(); // the newline after the answer
}

/// Parses the command line (C: `ParseCmdline()`). Returns the host and port given, if any, or
/// `None` after printing the help or an error, in which case the program should exit with 1.
fn parse_cmdline(args: &[String]) -> Option<(Option<String>, Option<String>)> {
    let mut host = None;
    let mut port = None;
    for arg in args.iter().skip(1) {
        if arg.starts_with('-') {
            if arg == "--help" {
                print!("{HELP}");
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

/// Starts the server (C: `main()` in `flyserver.c`).
fn main() {
    let mut server = Server::new();
    let mut ret = 0;

    // Load the YAML files. Topics must be loaded first, as users follow them.
    if !yaml::topics_load(yaml::TOPICS_FILE, &mut server.topics) {
        println!("Couldn't read {}", yaml::TOPICS_FILE);
        ret = 1;
    }
    if !yaml::users_load(yaml::USERS_FILE, &mut server.users, &server.topics) {
        println!("Couldn't read {}", yaml::USERS_FILE);
        ret = 1;
    }
    yaml::chat_load(yaml::CHAT_FILE, &mut server.host, &mut server.port);
    println!("szHost {}, szPort {}", server.host, server.port);
    println!("\nLoaded Topics:");
    server.topic_print_all();
    println!("\nLoaded Users:");
    server.user_print_all();
    if ret != 0 {
        std::process::exit(1);
    }

    // The command line is parsed after loading, so it overrides the YAML file.
    let args: Vec<String> = std::env::args().collect();
    let Some((host, port)) = parse_cmdline(&args) else {
        std::process::exit(1);
    };
    if let Some(host) = host {
        server.host = strs::zcpy(&host, rustchat_core::CHAT_HOST_SIZE);
    }
    if let Some(port) = port {
        server.port = strs::zcpy(&port, rustchat_core::CHAT_PORT_SIZE);
    }

    sigint_catch();

    println!(
        "\nHost {}, port {}, type {}",
        server.host,
        server.port,
        rustchat_core::sock_type_for_host(&server.host)
    );
    let ret = server.run();
    std::process::exit(ret);
}
