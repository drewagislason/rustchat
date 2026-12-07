//! The chat command table and plain-text packet parsing, ported from
//! `flychat/lib/flychatcmd.c`.
//!
//! # Packet format
//!
//! Inside the encryption (see [`crate::chatsec`]) every packet is one line of ASCII text:
//!
//! ```text
//! user,:cmd,content
//! ```
//!
//! - `user` is the sender's user name for packets from the client. In packets from the server
//!   it is the user who sent the message, or the receiving user for replies.
//! - `:cmd` is one of the commands in [`CHAT_CMDS`], plus two the server sends: `:admin` (a
//!   successful login as an administrator) and `:logout` (an administrator removed you).
//! - `content` depends on the command. Replies end in `200 OK`, `404 NOT FOUND` or
//!   `507 INSUFFICIENT STORAGE`.
//!
//! Examples:
//!
//! ```text
//! client -> server   drew,:login,drew portimer
//! server -> client   drew,:admin,200 OK
//! client -> server   drew,:msg,#birds hello bird people
//! server -> client   drew,:msg,200 OK
//! server -> others   drew,:msg,#birds hello bird people
//! client -> server   drew,:msg,#nosuchtopic hello
//! server -> client   drew,:msg,404 NOT FOUND
//! ```
//!
//! A bad login gets no reply at all; the client gives up after 1.5 seconds.

use crate::strs;
use crate::{CHAT_CMD_SIZE, CHAT_NAME_SIZE};

/// One entry in the command table (C: `flyChatCmd_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatCmd {
    /// The command, including the colon, e.g. `:login`.
    pub name: &'static str,
    /// Parameters, as shown in the help, e.g. `username pwd`.
    pub parms: &'static str,
    /// One-line description shown in the help.
    pub description: &'static str,
}

/// All commands, in the order the help lists them (C: `_aChatCmd[]`). Everything from `:create`
/// on is an administrator command; see [`is_admin`].
#[rustfmt::skip]
pub const CHAT_CMDS: [ChatCmd; 15] = [
    // user commands
    ChatCmd { name: ":login", parms: "username pwd", description: "logs user into the server" },
    ChatCmd { name: ":msg", parms: "{#topic} message", description: "send message" },
    ChatCmd { name: ":whoami", parms: "", description: "describes logged in user" },
    ChatCmd { name: ":setpwd", parms: "oldPwd newPwd", description: "sets a new password" },
    ChatCmd {
        name: ":setdesc",
        parms: "description",
        description: "set a new description for user",
    },
    ChatCmd {
        name: ":newtopic",
        parms: "#topic {:pwd} description",
        description: "create a #topic, with optional password",
    },
    ChatCmd { name: ":following", parms: "", description: "list #topics you are following" },
    ChatCmd {
        name: ":follow",
        parms: "#topic {pwd}",
        description: "follow a #topic, may need password",
    },
    ChatCmd { name: ":unfollow", parms: "#topic", description: "stop following a #topic" },
    ChatCmd {
        name: ":topics",
        parms: "{filter}",
        description: "find #topics you might want to follow",
    },
    ChatCmd {
        name: ":users",
        parms: "{filter}",
        description: "find @users you might want to chat with",
    },
    // admin commands
    ChatCmd {
        name: ":create",
        parms: "username pwd {:a} description",
        description: "creates a user",
    },
    ChatCmd { name: ":remove", parms: "username", description: "removes a user" },
    ChatCmd { name: ":killtopic", parms: "#topic", description: "deletes a topic" },
    ChatCmd { name: ":save", parms: "", description: "saves user and topic YAML files" },
];

/// Index of the first administrator command in [`CHAT_CMDS`].
const FIRST_ADMIN_CMD: usize = 11;

/// Is `name` a valid user name: under 32 bytes, with no spaces or commas
/// (C: `FlyChatCmdIsValidName()`)?
pub fn is_valid_name(name: &str) -> bool {
    name.len() < CHAT_NAME_SIZE && !name.contains(' ') && !name.contains(',')
}

/// Finds a command by its exact name, e.g. `:login` (C: `FlyChatCmdGetFn()`).
pub fn find(cmd: &str) -> Option<&'static ChatCmd> {
    CHAT_CMDS.iter().find(|c| c.name == cmd)
}

/// Is `cmd` a known command (C: `FlyChatCmdIsCmd()`)?
pub fn is_cmd(cmd: &str) -> bool {
    find(cmd).is_some()
}

/// Does `cmd` need administrator rights (C: `FlyChatCmdIsAdmin()`)?
pub fn is_admin(cmd: &str) -> bool {
    match CHAT_CMDS.iter().position(|c| c.name == cmd) {
        Some(i) => i >= FIRST_ADMIN_CMD,
        None => false,
    }
}

/// Returns the command help the client prints for `?`, one command per line
/// (C: `FlyChatCmdPrint()`). Administrator commands are only included if `admin` is true.
///
/// The three columns are padded to the widest entry, and like the C `printf("%-*s ...")` the
/// last column is padded too, so lines may end in spaces.
pub fn help_text(admin: bool) -> String {
    let count = if admin {
        CHAT_CMDS.len()
    } else {
        FIRST_ADMIN_CMD
    };
    let cmds = &CHAT_CMDS[..count];
    let w1 = cmds.iter().map(|c| c.name.len()).max().unwrap_or(0);
    let w2 = cmds.iter().map(|c| c.parms.len()).max().unwrap_or(0);
    let w3 = cmds.iter().map(|c| c.description.len()).max().unwrap_or(0);
    let mut out = String::new();
    for c in cmds {
        out.push_str(&format!(
            "{:<w1$} {:<w2$} {:<w3$}\n",
            c.name, c.parms, c.description
        ));
    }
    out
}

/// Splits a packet `user,:cmd,content` into its parts (C: `FlyChatUserCmdParse()`).
///
/// Returns the user name (cut to 31 bytes), the command (cut to 11 bytes) and the content.
/// The content is `None` if the packet doesn't have two commas. If it has no comma at all, the
/// user name is empty too.
///
/// # Examples
///
/// ```
/// use rustchat_core::cmd::parse_packet;
/// let (user, cmd, content) = parse_packet("drew,:msg,#birds hi, all");
/// assert_eq!((user.as_str(), cmd.as_str(), content), ("drew", ":msg", Some("#birds hi, all")));
/// ```
pub fn parse_packet(packet: &str) -> (String, String, Option<&str>) {
    let Some(comma1) = packet.find(',') else {
        return (String::new(), String::new(), None);
    };
    let user = strs::zcpy(&packet[..comma1], CHAT_NAME_SIZE);
    let rest = &packet[comma1 + 1..];
    match rest.find(',') {
        Some(comma2) => {
            let cmd = strs::zcpy(&rest[..comma2], CHAT_CMD_SIZE);
            (user, cmd, Some(&rest[comma2 + 1..]))
        }
        None => (user, String::new(), None),
    }
}

/// If `content` starts with `#topic` or `@user`, stores it in `topic` (cut to 31 bytes) and
/// returns the rest; otherwise leaves `topic` alone and returns `content` unchanged
/// (C: `FlyChatTopicGet()`). The client uses this to remember the current topic.
pub fn topic_get<'a>(topic: &mut String, content: &'a str) -> &'a str {
    if content.starts_with('@') || content.starts_with('#') {
        let (arg, rest) = strs::arg_cpy(content, CHAT_NAME_SIZE);
        *topic = arg;
        rest
    } else {
        content
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_packets() {
        assert_eq!(parse_packet("a,:b,c"), ("a".into(), ":b".into(), Some("c")));
        assert_eq!(parse_packet("a,:b,"), ("a".into(), ":b".into(), Some("")));
        assert_eq!(parse_packet("a,:b"), ("a".into(), "".into(), None));
        assert_eq!(parse_packet("nocomma"), ("".into(), "".into(), None));
        // command cut to 11 characters, like the C buffer
        let (_, cmd, _) = parse_packet("a,:abcdefghijklmn,x");
        assert_eq!(cmd, ":abcdefghij");
    }

    #[test]
    fn admin_commands() {
        assert!(!is_admin(":login"));
        assert!(!is_admin(":users"));
        assert!(is_admin(":create"));
        assert!(is_admin(":save"));
        assert!(!is_admin(":bogus"));
        assert!(is_cmd(":follow"));
        assert!(!is_cmd(":admin"));
    }

    #[test]
    fn help_columns() {
        let user = help_text(false);
        assert_eq!(user.lines().count(), 11);
        assert_eq!(
            user.lines().next().unwrap(),
            ":login     username pwd              logs user into the server              "
        );
        assert_eq!(help_text(true).lines().count(), 15);
    }

    #[test]
    fn topics() {
        let mut t = "#all".to_string();
        assert_eq!(topic_get(&mut t, "hello"), "hello");
        assert_eq!(t, "#all");
        assert_eq!(topic_get(&mut t, "@alicia  hi there"), "hi there");
        assert_eq!(t, "@alicia");
    }

    #[test]
    fn names() {
        assert!(is_valid_name("drew"));
        assert!(!is_valid_name("dr,ew"));
        assert!(!is_valid_name(&"x".repeat(32)));
    }
}
