//! The YAML files, ported from `flychat/lib/flychatyaml.c` and `flychatyamlserv.c`.
//!
//! | File              | C name           | Used by            | Holds                          |
//! | ----------------- | ---------------- | ------------------ | ------------------------------ |
//! | `rustchat.yaml`   | `flychat.yaml`   | client and server  | `ChatServer:` host and port    |
//! | `rustusers.yaml`  | `flyusers.yaml`  | server             | `ChatUsers:` users             |
//! | `rusttopics.yaml` | `flytopics.yaml` | server             | `ChatTopics:` topics           |
//!
//! All files are read from and written to the current directory. The contents are identical to
//! the C files, so the C files can simply be copied or renamed.
//!
//! # Why not a YAML library
//!
//! The C code doesn't use a YAML parser. It reads and writes a fixed line-by-line layout with
//! unquoted values, and it truncates values to its buffer sizes. A real YAML parser would read
//! some of the values the C server writes differently (a description containing `: ` or starting
//! with `*`, `&`, `!` or `[`, or a password like `yes` or `123`), and a YAML writer would quote
//! things the C reader then wouldn't strip. So this module reads and writes the same layout the
//! same way the C code does, using only the standard library.
//!
//! ```text
//! ChatServer:
//!   host: 127.0.0.1
//!   port: 4242
//!
//! ChatTopics:
//!   all:
//!     description: everyone
//!   hidden:
//!     pwd: pwd
//!     description: password protected
//!
//! ChatUsers:
//!   drew:
//!     pwd: portimer
//!     description: A really great guy
//!     admin: TRUE
//!     following:
//!       - all
//!       - hidden
//! ```
//!
//! Topic names are stored without the `#` in the files but with it in memory.

use crate::strs;
use crate::{CHAT_HOST_SIZE, CHAT_MSG_SIZE, CHAT_NAME_SIZE, CHAT_PORT_SIZE, CHAT_PWD_SIZE};
use crate::{CHAT_PACKET_SIZE, CHAT_TOPICS_MAX};
use std::fs;

/// Client and server config file (C: `flychat.yaml`).
pub const CHAT_FILE: &str = "rustchat.yaml";

/// Server user file (C: `flyusers.yaml`).
pub const USERS_FILE: &str = "rustusers.yaml";

/// Server topic file (C: `flytopics.yaml`).
pub const TOPICS_FILE: &str = "rusttopics.yaml";

/// A topic on the server (C: `flyChatTopic_t`). A slot with an empty `topic` is unused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Topic {
    /// The topic name with its `#`, e.g. `#birds`. Empty if this slot is free.
    pub topic: String,
    /// Password needed to follow the topic, or empty for a public topic.
    pub pwd: String,
    /// Description shown by `:topics` and `:following`.
    pub description: String,
}

/// A user on the server (C: `flyChatUser_t`). A slot with an empty `name` is unused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct User {
    /// User name. Empty if this slot is free.
    pub name: String,
    /// Password, which is also the encryption key.
    pub pwd: String,
    /// Description shown by `:whoami` and `:users`.
    pub description: String,
    /// The last direct message sent while this user was offline, delivered at the next login.
    pub last_msg: String,
    /// Administrators can use the admin commands.
    pub admin: bool,
    /// Topics this user follows, as indexes into the server's topic slots.
    pub following: Vec<usize>,
}

/// Splits file contents into lines the way the C code reads them with
/// `fgets(line, CHAT_PACKET_SIZE, fp)`: a line longer than 185 bytes comes back in pieces, and
/// the newline is removed.
fn c_lines(text: &str) -> Vec<String> {
    let max = CHAT_PACKET_SIZE - 1;
    let mut lines = Vec::new();
    for line in text.split_inclusive('\n') {
        let mut piece = line;
        while piece.len() > max {
            let part = strs::truncate(piece, max);
            lines.push(part.to_string());
            piece = &piece[part.len()..];
        }
        lines.push(piece.strip_suffix('\n').unwrap_or(piece).to_string());
    }
    lines
}

/// Finds a topic slot by name, ignoring case (C: `FlyChatTopicFind()`).
pub fn topic_find(topics: &[Topic], topic: &str) -> Option<usize> {
    topics
        .iter()
        .position(|t| !t.topic.is_empty() && strs::iequal(&t.topic, topic))
}

/// Reads the client/server config file (C: `FlyYamlChatLoad()`).
///
/// `host` and `port` are only changed for the lines found. Returns `true` if at least one was
/// found. Like the C code, every line read is echoed as ``szLine `...` `` (a debug print left in
/// `flychatyaml.c` that users of the C programs see on startup).
///
/// The C code crashes if the file doesn't exist. Here a missing file just returns `false` and
/// the defaults stay.
pub fn chat_load(filename: &str, host: &mut String, port: &mut String) -> bool {
    let Ok(text) = fs::read_to_string(filename) else {
        return false;
    };
    let lines = c_lines(&text);
    let mut worked = false;
    let mut iter = lines.iter();
    if let Some(first) = iter.next() {
        println!("szLine `{first}`");
        if first == "ChatServer:" {
            for line in iter {
                println!("szLine `{line}`");
                if let Some(value) = line.strip_prefix("  host: ") {
                    *host = strs::zcpy(value, CHAT_HOST_SIZE);
                    worked = true;
                } else if let Some(value) = line.strip_prefix("  port: ") {
                    *port = strs::zcpy(value, CHAT_PORT_SIZE);
                    worked = true;
                }
            }
        }
    }
    worked
}

/// Writes the client/server config file (C: `FlyYamlChatSave()`). Returns `false` if the file
/// can't be written.
pub fn chat_save(filename: &str, host: &str, port: &str) -> bool {
    let text = format!("ChatServer:\n  host: {host}\n  port: {port}\n");
    fs::write(filename, text).is_ok()
}

/// Reads the topic file into `topics`, which is cleared first (C: `FlyYamlTopicLoad()`).
///
/// `topics` keeps its length (the number of slots); unused slots are left empty. Returns
/// `false` only if the file can't be read (the C code crashes then). A file whose first line
/// isn't `ChatTopics:` loads no topics but still returns `true`, like the C code.
pub fn topics_load(filename: &str, topics: &mut [Topic]) -> bool {
    for t in topics.iter_mut() {
        *t = Topic::default();
    }
    let Ok(text) = fs::read_to_string(filename) else {
        return false;
    };
    let lines = c_lines(&text);
    if lines.first().map(|l| l.as_str()) != Some("ChatTopics:") {
        return true;
    }

    // `cur` is the slot being filled. Like C, lines before the first topic go to slot 0.
    let mut cur = 0;
    let mut first_time = true;
    for line in &lines[1..] {
        if let Some(value) = line.strip_prefix("    description: ") {
            if let Some(t) = topics.get_mut(cur) {
                t.description = strs::zcpy(value, CHAT_MSG_SIZE - "    description: ".len());
            }
        } else if let Some(value) = line.strip_prefix("    pwd: ") {
            if let Some(t) = topics.get_mut(cur) {
                t.pwd = strs::zcpy(value, CHAT_PWD_SIZE - "    pwd: ".len());
            }
        } else if let Some(rest) = line.strip_prefix("  ") {
            if let Some(colon) = rest.find(':') {
                if !first_time {
                    cur += 1;
                }
                first_time = false;
                if cur >= topics.len() {
                    break;
                }
                topics[cur].topic = format!("#{}", strs::zcpy(&rest[..colon], CHAT_NAME_SIZE - 1));
            }
        }
    }
    true
}

/// Writes the topic file (C: `FlyYamlTopicSave()`). Empty slots are skipped.
pub fn topics_save(filename: &str, topics: &[Topic]) -> bool {
    let mut text = String::from("ChatTopics:\n");
    for t in topics.iter().filter(|t| !t.topic.is_empty()) {
        text.push_str(&format!("  {}:\n", &t.topic[1..]));
        if !t.pwd.is_empty() {
            text.push_str(&format!("    pwd: {}\n", t.pwd));
        }
        if !t.description.is_empty() {
            text.push_str(&format!("    description: {}\n", t.description));
        }
    }
    fs::write(filename, text).is_ok()
}

/// Reads the user file into `users`, which is cleared first (C: `FlyYamlUserLoad()`).
///
/// Topics must be loaded first: each `following:` entry is looked up in `topics` and skipped
/// if the topic doesn't exist. Values are cut to the same lengths as in C (which means a
/// password longer than 22 characters is cut to 22 when loaded, as in C). Returns `false` only
/// if the file can't be read.
pub fn users_load(filename: &str, users: &mut [User], topics: &[Topic]) -> bool {
    for u in users.iter_mut() {
        *u = User::default();
    }
    let Ok(text) = fs::read_to_string(filename) else {
        return false;
    };
    let lines = c_lines(&text);
    if lines.first().map(|l| l.as_str()) != Some("ChatUsers:") || users.is_empty() {
        return true;
    }

    let mut cur = 0;
    let mut count = 0;
    let mut first_time = true;
    for line in &lines[1..] {
        if let Some(value) = line.strip_prefix("      - ") {
            let name = format!("#{}", strs::zcpy(value, CHAT_NAME_SIZE - 1));
            if let Some(t) = topic_find(topics, &name) {
                if users[cur].following.len() < CHAT_TOPICS_MAX {
                    users[cur].following.push(t);
                }
            }
        } else if let Some(value) = line.strip_prefix("    admin: ") {
            if value.starts_with("TRUE") {
                users[cur].admin = true;
            }
        } else if let Some(value) = line.strip_prefix("    description: ") {
            users[cur].description = strs::zcpy(value, CHAT_MSG_SIZE - "    description: ".len());
        } else if let Some(value) = line.strip_prefix("    pwd: ") {
            users[cur].pwd = strs::zcpy(value, CHAT_PWD_SIZE - "    pwd: ".len());
        } else {
            // a new user: "  name:"
            let b = line.as_bytes();
            if line.contains(':')
                && b.len() > 2
                && b[0] == b' '
                && b[1] == b' '
                && b[2] > b' '
                && b[2] <= b'~'
            {
                if count >= users.len() {
                    break;
                }
                if !first_time {
                    cur += 1;
                }
                first_time = false;
                count += 1;
                let colon = line.find(':').unwrap_or(line.len());
                users[cur].name = strs::zcpy(&line[2..colon], CHAT_NAME_SIZE);
            }
        }
    }
    true
}

/// Writes the user file (C: `FlyYamlUserSave()`). Empty slots are skipped. `topics` is needed to
/// turn each user's followed topic indexes back into names.
pub fn users_save(filename: &str, users: &[User], topics: &[Topic]) -> bool {
    let mut text = String::from("ChatUsers:\n");
    for u in users.iter().filter(|u| !u.name.is_empty()) {
        text.push_str(&format!("  {}:\n", u.name));
        if !u.pwd.is_empty() {
            text.push_str(&format!("    pwd: {}\n", u.pwd));
        }
        if !u.description.is_empty() {
            text.push_str(&format!("    description: {}\n", u.description));
        }
        text.push_str(&format!(
            "    admin: {}\n",
            if u.admin { "TRUE" } else { "FALSE" }
        ));
        if !u.following.is_empty() {
            text.push_str("    following:\n");
            for &t in &u.following {
                let name = topics.get(t).map(|t| t.topic.as_str()).unwrap_or("");
                text.push_str(&format!("      - {}\n", name.get(1..).unwrap_or("")));
            }
        }
    }
    fs::write(filename, text).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A unique scratch file name in the system temp directory.
    fn temp_file(name: &str) -> String {
        let dir = std::env::temp_dir().join(format!("rustchat-yaml-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir.join(name).to_string_lossy().into_owned()
    }

    const TOPICS: &str = "ChatTopics:\n  admin:\n    description: administrators\n  all:\n    \
        description: everyone\n  hidden:\n    pwd: pwd\n    description: password protected\n";

    const USERS: &str = "ChatUsers:\n  drew:\n    pwd: portimer\n    description: A really \
        great guy\n    admin: TRUE\n    following:\n      - admin\n      - all\n      - nosuch\n  \
        alicia:\n    pwd: cats\n    description: an excellent wife, who can find?\n    admin: \
        FALSE\n    following:\n      - all\n      - hidden\n";

    #[test]
    fn topics_and_users_round_trip() {
        let tf = temp_file("topics.yaml");
        let uf = temp_file("users.yaml");
        fs::write(&tf, TOPICS).unwrap();
        fs::write(&uf, USERS).unwrap();

        let mut topics = vec![Topic::default(); 5];
        assert!(topics_load(&tf, &mut topics));
        assert_eq!(topics[2].topic, "#hidden");
        assert_eq!(topics[2].pwd, "pwd");
        assert_eq!(topics[3], Topic::default());

        let mut users = vec![User::default(); 4];
        assert!(users_load(&uf, &mut users, &topics));
        assert_eq!(users[0].name, "drew");
        assert!(users[0].admin);
        assert_eq!(users[0].following, vec![0, 1]); // nosuch skipped
        assert_eq!(users[1].description, "an excellent wife, who can find?");
        assert!(!users[1].admin);

        // saving writes back exactly what the C code would (the unknown topic is gone)
        assert!(topics_save(&tf, &topics));
        assert!(users_save(&uf, &users, &topics));
        assert_eq!(fs::read_to_string(&tf).unwrap(), TOPICS);
        assert_eq!(
            fs::read_to_string(&uf).unwrap(),
            USERS.replace("      - nosuch\n", "")
        );
    }

    #[test]
    fn chat_file() {
        let f = temp_file("chat.yaml");
        assert!(chat_save(&f, "::1", "5000"));
        let mut host = String::from("x");
        let mut port = String::from("y");
        assert!(chat_load(&f, &mut host, &mut port));
        assert_eq!((host.as_str(), port.as_str()), ("::1", "5000"));
        assert!(!chat_load(&temp_file("missing.yaml"), &mut host, &mut port));
    }

    #[test]
    fn values_truncated_like_c() {
        let tf = temp_file("long.yaml");
        fs::write(
            &tf,
            "ChatUsers:\n  bob:\n    pwd: 123456789012345678901234567890\n",
        )
        .unwrap();
        let mut users = vec![User::default(); 2];
        users_load(&tf, &mut users, &[]);
        assert_eq!(users[0].pwd, "1234567890123456789012");
    }

    #[test]
    fn long_lines_split_like_fgets() {
        let long = "a".repeat(200);
        let lines = c_lines(&format!("{long}\nb\n"));
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].len(), 185);
        assert_eq!(lines[1].len(), 15);
        assert_eq!(lines[2], "b");
    }
}
