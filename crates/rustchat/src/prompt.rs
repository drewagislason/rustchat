//! A one-line editor, ported from `flylibc/lib/FlyKeyPrompt.c`.
//!
//! [`Prompt`] holds the line being typed and the cursor position, and echoes each key to the
//! screen as it is fed in, using only plain characters, spaces and backspaces (`\x08`), so it
//! works on any terminal. Supported keys:
//!
//! | Key                    | Action                          |
//! | ---------------------- | ------------------------------- |
//! | printable ASCII        | insert at the cursor            |
//! | Left, Ctrl-B           | move left                       |
//! | Right, Ctrl-F          | move right                      |
//! | Home, Ctrl-A           | start of line                   |
//! | End, Ctrl-E            | end of line                     |
//! | Ctrl-K                 | delete to the end of the line   |
//! | Backspace              | delete left of the cursor       |
//! | Delete                 | delete at the cursor            |
//! | Enter                  | finish the line                 |
//! | Esc                    | tell the caller to clear        |
//!
//! Everything else is ignored. When the line is full, typing rings the bell.

use crate::term;
use std::io::Write;

/// The line being edited (C: `flyKeyPrompt_t`).
pub struct Prompt {
    /// Buffer size in C terms; the line holds at most `size - 1` characters.
    size: usize,
    /// The text typed so far (printable ASCII only).
    line: Vec<u8>,
    /// Cursor position, 0 to `line.len()`.
    pos: usize,
}

impl Prompt {
    /// Makes an empty prompt for lines of up to `size - 1` characters (C: `FlyKeyPromptNew()`).
    pub fn new(size: usize) -> Prompt {
        Prompt {
            size,
            line: Vec::new(),
            pos: 0,
        }
    }

    /// Feeds one key, updating the line and the screen (C: `FlyKeyPromptFeed()`).
    ///
    /// Returns the line length when Enter is pressed, -2 for Esc, and -1 for anything else.
    pub fn feed(&mut self, out: &mut impl Write, key: u16) -> i32 {
        let mut ret = -1;
        let len = self.line.len();
        let pos = self.pos;
        let n = len - pos; // characters right of the cursor
        let mut screen: Vec<u8> = Vec::new();

        if (b' ' as u16..=b'~' as u16).contains(&key) {
            // insert a character
            if len + 1 < self.size {
                self.line.insert(pos, key as u8);
                self.pos += 1;
                screen.extend_from_slice(&self.line[pos..]);
                screen.extend(std::iter::repeat_n(8u8, n));
            } else {
                screen.push(7); // bell: line is full
            }
        } else if key == term::KEY_CTRL_B || key == term::KEY_LEFT {
            if pos > 0 {
                screen.push(8);
                self.pos -= 1;
            }
        } else if key == term::KEY_CTRL_F || key == term::KEY_RIGHT {
            if pos < len {
                screen.push(self.line[pos]);
                self.pos += 1;
            }
        } else if key == term::KEY_CTRL_A || key == term::KEY_HOME {
            if pos > 0 {
                screen.extend(std::iter::repeat_n(8u8, pos));
                self.pos = 0;
            }
        } else if key == term::KEY_CTRL_E || key == term::KEY_END {
            if pos < len {
                screen.extend_from_slice(&self.line[pos..]);
                self.pos = len;
            }
        } else if key == term::KEY_CTRL_K {
            // kill to end of line: blank it out on screen, then back up
            self.line.truncate(pos);
            screen.extend(std::iter::repeat_n(b' ', n));
            screen.extend(std::iter::repeat_n(8u8, n));
        } else if key == term::KEY_BACKSPACE {
            if pos > 0 {
                self.line.remove(pos - 1);
                screen.push(8);
                screen.extend_from_slice(&self.line[pos - 1..]);
                screen.push(b' ');
                screen.extend(std::iter::repeat_n(8u8, n + 1));
                self.pos -= 1;
            }
        } else if key == term::KEY_DELETE {
            if pos < len {
                self.line.remove(pos);
                screen.extend_from_slice(&self.line[pos..]);
                screen.push(b' ');
                screen.extend(std::iter::repeat_n(8u8, n));
            }
        } else if key == term::KEY_ENTER {
            screen.extend_from_slice(&self.line[pos..]);
            ret = len as i32;
        } else if key == term::KEY_ESC {
            screen.extend_from_slice(&self.line[pos..]);
            ret = -2;
        }

        let _ = out.write_all(&screen);
        let _ = out.flush();
        ret
    }

    /// The line typed so far (C: `FlyKeyPromptGets()`).
    pub fn gets(&self) -> String {
        String::from_utf8_lossy(&self.line).into_owned()
    }

    /// Length of the line (C: `FlyKeyPromptLen()`).
    pub fn len(&self) -> usize {
        self.line.len()
    }

    /// Empties the line without touching the screen (C: `FlyKeyPromptClear()`).
    pub fn clear(&mut self) {
        self.line.clear();
        self.pos = 0;
    }

    /// Draws the line, assuming the cursor is where it starts, then backs up to the cursor
    /// position (C: `FlyKeyPromptRedraw()`).
    pub fn redraw(&self, out: &mut impl Write) {
        let _ = out.write_all(&self.line);
        let back = vec![8u8; self.line.len() - self.pos];
        let _ = out.write_all(&back);
        let _ = out.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_str(p: &mut Prompt, out: &mut Vec<u8>, s: &str) {
        for b in s.bytes() {
            p.feed(out, b as u16);
        }
    }

    #[test]
    fn typing_and_enter() {
        let mut p = Prompt::new(142);
        let mut out = Vec::new();
        feed_str(&mut p, &mut out, "hello");
        assert_eq!(out, b"hello");
        assert_eq!(p.feed(&mut out, term::KEY_ENTER), 5);
        assert_eq!(p.gets(), "hello");
    }

    #[test]
    fn editing_echo_matches_c() {
        let mut p = Prompt::new(142);
        let mut out = Vec::new();
        feed_str(&mut p, &mut out, "abc");
        out.clear();
        p.feed(&mut out, term::KEY_LEFT);
        p.feed(&mut out, term::KEY_BACKSPACE);
        // left: \b, backspace removing 'b' with 'c' after it: \b c ' ' \b\b
        assert_eq!(out, b"\x08\x08c \x08\x08");
        assert_eq!(p.gets(), "ac");
        out.clear();
        p.feed(&mut out, b'X' as u16);
        assert_eq!(out, b"Xc\x08");
        assert_eq!(p.gets(), "aXc");
        out.clear();
        p.feed(&mut out, term::KEY_CTRL_A);
        p.feed(&mut out, term::KEY_CTRL_K);
        assert_eq!(out, b"\x08\x08   \x08\x08\x08");
        assert_eq!(p.len(), 0);
    }

    #[test]
    fn full_line_rings_bell() {
        let mut p = Prompt::new(3);
        let mut out = Vec::new();
        feed_str(&mut p, &mut out, "abc");
        assert_eq!(out, b"ab\x07");
        assert_eq!(p.feed(&mut out, term::KEY_ESC), -2);
    }
}
