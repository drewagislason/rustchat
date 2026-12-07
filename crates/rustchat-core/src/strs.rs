//! C-style string helpers, ported from `flylibc` (`FlyStr.c` and `FlyStrZ.c`).
//!
//! The C programs keep every string in a fixed-size `char` array, so text is silently cut off
//! when it doesn't fit, and arguments are split on blanks. To behave exactly like the C code
//! (and produce identical packets), the Rust code uses these helpers instead of Rust's richer
//! string functions. Sizes passed in are C buffer sizes, which include room for the NUL, so a
//! `size` of 32 keeps at most 31 bytes.

/// Is this a C `isblank()` character (space or tab)?
fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// Is this a C `isspace()` character (space, tab, newline, vertical tab, form feed, return)?
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// Cuts `s` to at most `max_len` bytes, backing up if needed so a UTF-8 character isn't split.
/// Chat text is ASCII in practice, so this normally cuts at exactly `max_len`.
pub fn truncate(s: &str, max_len: usize) -> &str {
    if s.len() <= max_len {
        return s;
    }
    let mut end = max_len;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Copies `s` as C's `FlyStrZCpy()` would into a buffer of `size` bytes: at most `size - 1`
/// bytes are kept.
///
/// # Examples
///
/// ```
/// use rustchat_core::strs::zcpy;
/// assert_eq!(zcpy("portimer", 5), "port");
/// ```
pub fn zcpy(s: &str, size: usize) -> String {
    truncate(s, size.saturating_sub(1)).to_string()
}

/// Skips leading blanks (spaces and tabs), like `FlyStrSkipWhite()`.
pub fn skip_white(s: &str) -> &str {
    let n = s.bytes().take_while(|&b| is_blank(b)).count();
    &s[n..]
}

/// Splits off the first argument of `src`, like `FlyStrArgCpy()`.
///
/// Leading blanks are skipped, then everything up to the next whitespace is the argument. The
/// argument is cut to `size - 1` bytes (the C buffer size), but the whole argument is always
/// skipped. Returns the argument and the rest of the string with its leading blanks skipped.
///
/// # Examples
///
/// ```
/// use rustchat_core::strs::arg_cpy;
/// assert_eq!(arg_cpy("  #birds  hello there", 32), ("#birds".to_string(), "hello there"));
/// assert_eq!(arg_cpy("abcdef rest", 4), ("abc".to_string(), "rest"));
/// ```
pub fn arg_cpy(src: &str, size: usize) -> (String, &str) {
    let src = skip_white(src);
    let arg_len = src.bytes().take_while(|&b| !is_space(b)).count();
    let arg = zcpy(&src[..arg_len], size);
    (arg, skip_white(&src[arg_len..]))
}

/// Case-insensitive (ASCII) string compare for equality, like `FlyStrICmp() == 0`.
pub fn iequal(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Case-insensitive (ASCII) substring search, like C's `strcasestr() != NULL`.
pub fn icontains(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

/// Turns bytes received from C into a Rust string, stopping at the first NUL like C does.
/// Bytes that aren't valid UTF-8 become the replacement character.
pub fn from_c_bytes(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// Formats one line of a hex dump exactly like `FlyStrDumpLine()` with 16 columns:
///
/// ```text
/// 00000000  01 02 00 a0 00 5f 70 72  69 6e 74 66 00 00 9e 00  |....._printf....|
/// ```
fn dump_line(bytes: &[u8], addr: usize) -> String {
    const COLS: usize = 16;
    let mut line = format!("{addr:08x}  ");
    for i in 0..COLS {
        let sep = if i == COLS / 2 { " " } else { "" };
        if i < bytes.len() {
            line.push_str(&format!("{sep}{:02x} ", bytes[i]));
        } else {
            line.push_str(&format!("{sep}   "));
        }
    }
    line.push_str(" |");
    for i in 0..COLS {
        if i < bytes.len() {
            let b = bytes[i];
            // C isprint(): 0x20 through 0x7e
            line.push(if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            });
        } else {
            line.push(' ');
        }
    }
    line.push('|');
    line
}

/// Returns a hex dump of `bytes`, one line per 16 bytes, each ending in `\n`, exactly like
/// `FlyStrDump()` prints it.
pub fn dump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&dump_line(chunk, i * 16));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arg_cpy_matches_c() {
        assert_eq!(arg_cpy("", 32), (String::new(), ""));
        assert_eq!(arg_cpy("one", 32), ("one".to_string(), ""));
        assert_eq!(arg_cpy("\tone\t two ", 32), ("one".to_string(), "two "));
        // a newline ends the argument but is not skipped afterwards (isblank vs isspace)
        assert_eq!(arg_cpy("a\nb", 32), ("a".to_string(), "\nb"));
    }

    #[test]
    fn zcpy_truncates() {
        assert_eq!(zcpy("hello", 6), "hello");
        assert_eq!(zcpy("hello", 5), "hell");
        assert_eq!(zcpy("hello", 0), "");
    }

    #[test]
    fn case_insensitive() {
        assert!(iequal("#BIRDS", "#birds"));
        assert!(!iequal("#bird", "#birds"));
        assert!(icontains("Anything to do with BIRDS", "birds"));
    }

    #[test]
    fn dump_format() {
        let d = dump(b"\x01\x02\x00\xa0\x00_printf\x00\x00\x9e\x00\x12");
        assert_eq!(
            d,
            "00000000  01 02 00 a0 00 5f 70 72  69 6e 74 66 00 00 9e 00  |....._printf....|\n\
             00000010  12                                                |.               |\n"
        );
    }

    #[test]
    fn c_bytes_stop_at_nul() {
        assert_eq!(from_c_bytes(b"abc\0def"), "abc");
        assert_eq!(from_c_bytes(b"abc"), "abc");
    }
}
