//! Raw terminal input, ported from the parts of `flylibc/lib/FlyKey.c` that `flychat` uses.
//!
//! The client reads the keyboard one key at a time, without waiting for Enter, so it can show
//! incoming messages while you type. That needs the terminal in "raw" input mode. Like FlyKey:
//!
//! - Only input is raw. Output processing is left alone, so `\n` still moves to the start of the
//!   next line.
//! - Signals from the keyboard are off, so Ctrl-C arrives as key 3 instead of SIGINT.
//! - A read waits at most 1/10 second (`VMIN = 0`, `VTIME = 1`), and [`get_key`] returns
//!   [`KEY_IDLE`] if nothing was typed, so the client can check the network in between.
//! - The original settings are put back on exit ([`raw_disable`]) and if the program is killed.
//!
//! This uses POSIX `termios` through the `libc` crate, which works the same on macOS and Linux.
//!
//! Keys are numbered like FlyKey's `flyKey_t`: printable ASCII and control keys are their byte
//! value, and arrows and other special keys are 128 and up (see the `KEY_` constants).

use std::io::Write;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Ctrl-A: go to the start of the line.
pub const KEY_CTRL_A: u16 = 1;
/// Ctrl-B: move left.
pub const KEY_CTRL_B: u16 = 2;
/// Ctrl-C: quit the client.
pub const KEY_CTRL_C: u16 = 3;
/// Ctrl-E: go to the end of the line.
pub const KEY_CTRL_E: u16 = 5;
/// Ctrl-F: move right.
pub const KEY_CTRL_F: u16 = 6;
/// Ctrl-K: delete to the end of the line.
pub const KEY_CTRL_K: u16 = 11;
/// Enter (carriage return in raw mode).
pub const KEY_ENTER: u16 = 13;
/// Esc: clear the line.
pub const KEY_ESC: u16 = 27;
/// Backspace (the Delete key on a Mac keyboard sends this).
pub const KEY_BACKSPACE: u16 = 127;
/// Up arrow: recall the last line sent.
pub const KEY_UP: u16 = 128;
/// Down arrow: clear the line.
pub const KEY_DOWN: u16 = 129;
/// Left arrow.
pub const KEY_LEFT: u16 = 130;
/// Right arrow.
pub const KEY_RIGHT: u16 = 131;
/// Home.
pub const KEY_HOME: u16 = 132;
/// End.
pub const KEY_END: u16 = 133;
/// Forward delete (fn-Delete on a Mac).
pub const KEY_DELETE: u16 = 211;
/// No key was pressed within 1/10 second (C: `FLY_KEY_IDLE`).
pub const KEY_IDLE: u16 = 253;
/// A key or escape sequence the client doesn't use (Alt-keys, function keys, non-ASCII).
pub const KEY_OTHER: u16 = 254;

/// The terminal settings from before raw mode, saved the first time.
static ORIG_TERM: OnceLock<libc::termios> = OnceLock::new();

/// True while the terminal is in raw mode.
static RAW_ON: AtomicBool = AtomicBool::new(false);

/// Puts the original terminal settings back. Safe to call from a signal handler: it only calls
/// `tcsetattr()`.
fn restore(when: libc::c_int) {
    if RAW_ON.swap(false, Ordering::SeqCst) {
        if let Some(orig) = ORIG_TERM.get() {
            // SAFETY: `orig` is a valid termios read from this terminal by tcgetattr().
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, when, orig);
            }
        }
    }
}

/// Handler for signals that end the program (kill, hang-up...): restore the terminal, then die
/// from the same signal as if there were no handler. This is what FlySignal does for FlyKey.
extern "C" fn on_fatal_signal(sig: libc::c_int) {
    restore(libc::TCSANOW);
    // SAFETY: signal() and raise() are async-signal-safe.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Turns raw mode on, if it isn't already (C: `FlyKeyRawEnable()`). Does nothing harmful if
/// stdin is not a terminal.
pub fn raw_enable() {
    if RAW_ON.load(Ordering::SeqCst) {
        return;
    }
    if ORIG_TERM.get().is_none() {
        // SAFETY: tcgetattr() fills in a zeroed termios struct, which is plain data.
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut orig) } != 0 {
            return; // not a terminal
        }
        let _ = ORIG_TERM.set(orig);
        let handler = on_fatal_signal as *const () as libc::sighandler_t;
        for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT, libc::SIGINT] {
            // SAFETY: the handler only calls async-signal-safe functions.
            unsafe {
                libc::signal(sig, handler);
            }
        }
    }
    let Some(orig) = ORIG_TERM.get() else {
        return;
    };
    let mut raw = *orig;
    // SAFETY: cfmakeraw() only modifies the struct passed in.
    unsafe {
        libc::cfmakeraw(&mut raw);
    }
    raw.c_oflag = orig.c_oflag; // input raw only, keep output processing
    raw.c_lflag &= !libc::ISIG; // Ctrl-C is a key, not a signal
    raw.c_cc[libc::VMIN] = 0; // read() returns after 1/10th sec if no key
    raw.c_cc[libc::VTIME] = 1;
    // SAFETY: `raw` is a valid termios derived from the terminal's own settings.
    unsafe {
        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSADRAIN, &raw);
    }
    RAW_ON.store(true, Ordering::SeqCst);
}

/// Puts the terminal back the way it was (C: `FlyKeyRawDisable()`). Call before exiting.
pub fn raw_disable() {
    let _ = std::io::stdout().flush();
    restore(libc::TCSADRAIN);
}

/// Reads one byte from the keyboard, waiting at most 1/10 second (C: `FlyKeyRawGetKey()`).
/// Output is flushed first so the prompt is visible.
fn read_byte() -> Option<u8> {
    let _ = std::io::stdout().flush();
    raw_enable();
    let mut byte = [0u8; 1];
    // SAFETY: reading at most 1 byte into a 1-byte buffer.
    let n = unsafe { libc::read(libc::STDIN_FILENO, byte.as_mut_ptr().cast(), 1) };
    if n == 1 {
        Some(byte[0])
    } else {
        if ORIG_TERM.get().is_none() {
            // Not a terminal (e.g. input from /dev/null): read() doesn't wait, so wait here
            // instead of spinning.
            std::thread::sleep(Duration::from_millis(100));
        }
        None
    }
}

/// Decodes the rest of an escape sequence after `Esc` (C: `FlyKeyGetEscKey()`). A lone Esc
/// (nothing follows within 1/10 second) is [`KEY_ESC`].
fn esc_key() -> u16 {
    match read_byte() {
        None => KEY_ESC,
        Some(b'[') => csi_key(),
        Some(b'O') => match read_byte() {
            Some(b'A') => KEY_UP,
            Some(b'B') => KEY_DOWN,
            Some(b'C') => KEY_RIGHT,
            Some(b'D') => KEY_LEFT,
            Some(b'H') => KEY_HOME,
            Some(b'F') => KEY_END,
            _ => KEY_OTHER,
        },
        Some(_) => KEY_OTHER, // Alt-key
    }
}

/// Decodes a `Esc [ params final` sequence, such as `Esc [ A` (up) or `Esc [ 3 ~` (delete).
/// Sequences with modifiers (e.g. Shift-Up, `Esc [ 1 ; 2 A`) are not plain keys, so they are
/// [`KEY_OTHER`], as the C client effectively ignores them too.
fn csi_key() -> u16 {
    let mut params = String::new();
    loop {
        match read_byte() {
            None => return KEY_OTHER,
            Some(b) if (0x30..=0x3f).contains(&b) => params.push(b as char),
            Some(b) if (0x40..=0x7e).contains(&b) => {
                let plain = params.is_empty() || params == "1";
                return match (b, params.as_str()) {
                    (b'A', _) if plain => KEY_UP,
                    (b'B', _) if plain => KEY_DOWN,
                    (b'C', _) if plain => KEY_RIGHT,
                    (b'D', _) if plain => KEY_LEFT,
                    (b'H', _) if plain => KEY_HOME,
                    (b'F', _) if plain => KEY_END,
                    (b'~', "1") | (b'~', "7") => KEY_HOME,
                    (b'~', "4") | (b'~', "8") => KEY_END,
                    (b'~', "3") => KEY_DELETE,
                    _ => KEY_OTHER,
                };
            }
            Some(_) => return KEY_OTHER,
        }
    }
}

/// Gets the next key, or [`KEY_IDLE`] if none was pressed within 1/10 second
/// (C: `FlyKeyGetKey()` with an idle function that returns `TRUE`).
pub fn get_key() -> u16 {
    match read_byte() {
        None => KEY_IDLE,
        Some(27) => esc_key(),
        Some(b) if b < 0x80 => b as u16,
        Some(_) => KEY_OTHER, // non-ASCII (UTF-8) input isn't supported, as in C
    }
}
