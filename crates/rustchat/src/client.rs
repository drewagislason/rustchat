//! The chat client: building packets from what you type, showing what arrives, and the main
//! loop. Ported from `flychat/src/flychat.c`.
//!
//! The loop ([`chat_client`]) alternates between the keyboard and the network without threads:
//! it waits up to 1/10 second for a key ([`term::get_key`]), feeds it to the line editor
//! ([`Prompt`]), sends a packet when Enter is pressed, then handles any packets that arrived.
//! When a message arrives while you're typing, the prompt line is erased, the message printed,
//! and the prompt redrawn with your half-typed line.
//!
//! The prompt shows the current topic, e.g. `#birds> `, or just `> ` for `#all`. Messages
//! without a `#topic` or `@user` go to the current topic.

use crate::prompt::Prompt;
use crate::term;
use rustchat_core::chatsec::{ChatSec, Recv};
use rustchat_core::cmd;
use rustchat_core::strs::{self, arg_cpy};
use rustchat_core::{CHAT_CMD_SIZE, CHAT_MSG_SIZE, CHAT_NAME_SIZE, CHAT_PACKET_SIZE};
use rustchat_core::{CHAT_SZ_STATUS_NOT_FOUND, CHAT_SZ_STATUS_OK};
use std::io::Write;
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// How long to wait for the server to answer before saying it didn't.
const RSP_TIMEOUT: Duration = Duration::from_millis(1500);

/// Everything the client keeps track of (C: `flyChatState_t`).
pub struct ChatState {
    /// Logged-in user name, or empty if not logged in. Only set by a successful login reply.
    pub name: String,
    /// The new password while a `:setpwd` is waiting for its reply.
    pub pwd: String,
    /// Current topic (`#birds`) or user (`@alicia`) that messages go to.
    pub topic: String,
    /// The last line entered, recalled with the up arrow.
    pub last_line: String,
    /// Server host.
    pub host: String,
    /// Server port.
    pub port: String,
    /// The line being typed.
    prompt: Prompt,
    /// Set while a `:login` is waiting for its reply.
    logging_in: bool,
    /// Set after sending, until the server answers or [`RSP_TIMEOUT`] passes.
    rsp_expected: bool,
    /// Keys and receive buffer for the connection.
    chat_sec: ChatSec,
    /// Logged in as an administrator (shows the admin commands in the help).
    admin: bool,
}

impl ChatState {
    /// Makes the client state for the given server (C: the `memset` and setup in `main()`).
    pub fn new(host: &str, port: &str) -> ChatState {
        ChatState {
            name: String::new(),
            pwd: String::new(),
            topic: "#all".to_string(),
            last_line: String::new(),
            host: host.to_string(),
            port: port.to_string(),
            prompt: Prompt::new(CHAT_MSG_SIZE),
            logging_in: false,
            rsp_expected: false,
            chat_sec: ChatSec::new(),
            admin: false,
        }
    }

    /// Forgets the login, e.g. after an administrator logs you out (C: `ChatStateReset()`).
    fn reset(&mut self) {
        self.name.clear();
        self.pwd.clear();
        self.topic = "#all".to_string();
        self.prompt.clear();
        self.admin = false;
    }

    /// Builds the packet `user,:cmd,content` for a line you typed, or returns `None` if it isn't
    /// a valid command (C: `PacketNew()`).
    ///
    /// - A line not starting with `:` is a `:msg`.
    /// - `:msg` content starting with `#topic` or `@user` changes the current topic; otherwise
    ///   the current topic is added in front, e.g. `drew,:msg,#birds hello`.
    /// - `:login user pwd` sets up the key, user name and a new nonce for the encryption. You
    ///   are only logged in when the server's reply arrives.
    /// - Every other command needs you to be logged in.
    pub fn packet_new(&mut self, line: &str) -> Option<String> {
        let (cmd_name, mut content) = if line.starts_with(':') {
            arg_cpy(line, CHAT_CMD_SIZE)
        } else {
            (":msg".to_string(), line)
        };

        let mut login = false;
        if cmd_name == ":login" {
            login = true;
            self.logging_in = true;
        } else if cmd_name == ":setpwd" {
            // remember the new password (the 2nd argument) until the reply comes
            let (_, new_pwd) = arg_cpy(content, CHAT_NAME_SIZE);
            if !new_pwd.is_empty() {
                self.pwd = strs::zcpy(new_pwd, CHAT_NAME_SIZE);
            }
        }

        // must have a user name for all commands except :login
        let valid = if self.name.is_empty() && !login {
            false
        } else {
            cmd::is_cmd(&cmd_name)
        };
        if !valid {
            return None;
        }

        if cmd_name == ":msg" {
            content = cmd::topic_get(&mut self.topic, content);
        }

        let mut packet = if login {
            // :login username password
            let (name, pwd) = arg_cpy(content, CHAT_NAME_SIZE);
            if !cmd::is_valid_name(&name) {
                println!("Invalid username! Don't use commas or spaces");
                return None;
            } else if pwd.is_empty() {
                println!("Missing name or password");
                return None;
            }
            // Note: like C, the key is everything after the name, not just the next word.
            self.name.clear();
            self.chat_sec.user_set(&name);
            self.chat_sec.pwd_set(pwd);
            self.chat_sec.nonce_new();
            name
        } else {
            self.name.clone()
        };

        packet.push(',');
        packet.push_str(&cmd_name);
        packet.push(',');
        if cmd_name == ":msg" {
            packet.push_str(&self.topic);
            packet.push(' ');
        }
        packet.push_str(content);
        Some(strs::zcpy(&packet, CHAT_PACKET_SIZE))
    }

    /// Erases the prompt line with backspace-space-backspace so a message can be printed in its
    /// place (C: `FlyChatPromptUndraw()`).
    fn prompt_undraw(&self, out: &mut impl Write) {
        let mut n = self.prompt.len() + 2;
        if self.topic != "#all" {
            n += self.topic.len();
        }
        let _ = out.write_all(&b"\x08 \x08".repeat(n));
    }

    /// Handles a packet from the server and shows it (C: `ProcessReceive()`). Returns `true` if
    /// the prompt should be printed again.
    ///
    /// - A login reply (`:login` or `:admin` with `200 OK`) logs you in.
    /// - A `:setpwd` `200 OK` switches the key to the new password.
    /// - `:logout` means an administrator removed you.
    /// - A packet from someone else is shown as `@sender: content`.
    /// - Your own `200 OK` is not shown; `404 NOT FOUND` is. Both end a command.
    /// - Anything else from yourself is a line of a list (`:users`, `:topics`...) and is shown
    ///   as is, without a new prompt, because more lines may follow.
    pub fn process_receive(&mut self, out: &mut impl Write, len: usize, packet: &str) -> bool {
        let mut need_prompt = false;
        let mut line = String::new();

        if rustchat_core::verbose() {
            println!("\nreceived len {len}: `{packet}`");
        }

        let (name, cmd_name, content) = cmd::parse_packet(packet);
        if let Some(content) = content {
            let ok = content == CHAT_SZ_STATUS_OK;
            let html_code = ok || content == CHAT_SZ_STATUS_NOT_FOUND;
            let admin = cmd_name == ":admin";

            if cmd_name == ":logout" {
                // logged out by an admin
                self.reset();
                line = "Logged out".to_string();
                need_prompt = true;
            } else if ok && cmd_name == ":setpwd" {
                // switch to the new key, then forget the plain-text password
                let pwd = std::mem::take(&mut self.pwd);
                self.chat_sec.pwd_set(&pwd);
                line = "password changed".to_string();
                need_prompt = true;
            } else if (admin || cmd_name == ":login") && ok {
                // successful login
                self.name = name;
                self.admin = admin;
                self.topic = "#all".to_string();
                line = format!(
                    "logged in as {}{}",
                    self.name,
                    if admin { "(admin)" } else { "" }
                );
                self.logging_in = false;
                need_prompt = true;
            } else if self.name != name {
                // a message from someone else
                line = format!("@{name}: {content}");
                need_prompt = true;
            } else if html_code {
                // the end of a command: show only errors
                if !ok {
                    line = content.to_string();
                }
                need_prompt = true;
            } else {
                // could be a list of things, like users or #topics
                line = content.to_string();
            }
        }

        // the C code formats into a CHAT_MSG_SIZE buffer, so long lines are cut
        let line = strs::zcpy(&line, CHAT_MSG_SIZE);
        if !line.is_empty() {
            self.prompt_undraw(out);
            let _ = writeln!(out, "{line}");
        }
        need_prompt
    }
}

/// Connects to the server (C: `FlySockNew(..., FLY_SOCK_CLIENT)`), printing the same messages
/// as the C library on failure.
fn connect(host: &str, port: &str) -> Option<TcpStream> {
    let Some(addr) = rustchat_core::resolve(host, port) else {
        println!("Socket Failed");
        println!("No Socket");
        return None;
    };
    match TcpStream::connect(addr) {
        Ok(stream) => Some(stream),
        Err(_) => {
            println!("connect failed");
            println!("No Socket");
            None
        }
    }
}

/// The client main loop (C: `ChatClient()`). Returns 0 when you quit with Ctrl-C or the server
/// disconnects, or 1 if it couldn't connect.
pub fn chat_client(state: &mut ChatState) -> i32 {
    let mut out = std::io::stdout();
    let ipv6 = rustchat_core::sock_type_for_host(&state.host) == rustchat_core::SOCK_TYPE_IPV6_TCP;

    println!("\nWelcome to rustchat. Log-in by typing `:login user pwd`");
    println!(
        "Server ip {}, port {}, {}",
        state.host,
        state.port,
        if ipv6 { "IPv6" } else { "IPv4" }
    );
    println!("Enter ? for help, Ctrl+C to exit\n");

    let Some(mut stream) = connect(&state.host, &state.port) else {
        println!(
            "Cannot connect to host `{}`, port {} Failed",
            state.host, state.port
        );
        return 1;
    };
    if stream.set_nonblocking(true).is_err() {
        println!(
            "Cannot connect to host `{}`, port {} Failed",
            state.host, state.port
        );
        return 1;
    }

    state.topic = "#all".to_string();
    let mut need_prompt = true;
    let mut rsp_time = Instant::now();
    let mut done = false;

    while !done {
        // no answer from the server... let the user know
        if state.rsp_expected && rsp_time.elapsed() > RSP_TIMEOUT {
            if state.logging_in {
                println!("Failed to login");
            } else {
                println!("Server not responding");
            }
            state.logging_in = false;
            state.rsp_expected = false;
            need_prompt = true;
        }

        // don't print the prompt right away; give the server time to respond
        if need_prompt {
            let topic = if state.topic == "#all" {
                ""
            } else {
                state.topic.as_str()
            };
            print!("{topic}> ");
            state.prompt.redraw(&mut out);
            state.rsp_expected = false;
            need_prompt = false;
        }

        let key = term::get_key();
        if key != term::KEY_IDLE {
            if key == term::KEY_CTRL_C {
                println!();
                break;
            }

            // prompt_len: -1 = still editing, -2 = Esc pressed, 0 or more = Enter pressed
            // with that many characters (see Prompt::feed)
            let prompt_len = if key == term::KEY_UP {
                // recall the previous line
                state.prompt.feed(&mut out, term::KEY_CTRL_A);
                state.prompt.feed(&mut out, term::KEY_CTRL_K);
                for b in state.last_line.clone().bytes() {
                    state.prompt.feed(&mut out, b as u16);
                }
                -1
            } else if key == term::KEY_DOWN {
                state.prompt.feed(&mut out, term::KEY_CTRL_A);
                state.prompt.feed(&mut out, term::KEY_CTRL_K);
                -1
            } else {
                state.prompt.feed(&mut out, key)
            };

            // Esc clears the line
            if prompt_len == -2 {
                state.prompt.feed(&mut out, term::KEY_CTRL_A);
                state.prompt.feed(&mut out, term::KEY_CTRL_K);
            }

            // Enter pressed
            if prompt_len >= 0 {
                println!();
            }

            if prompt_len == 0 {
                need_prompt = true;
            } else if prompt_len > 0 {
                let line = state.prompt.gets();
                state.last_line = strs::zcpy(&line, CHAT_PACKET_SIZE);

                if prompt_len == 1 && line == "?" {
                    // display help
                    state.prompt.clear();
                    print!("{}", cmd::help_text(state.admin));
                    println!("\nEnter ? for help, Ctrl+C to exit");
                    need_prompt = true;
                } else {
                    let packet = state.packet_new(&line);
                    state.prompt.clear();
                    match packet {
                        None => {
                            if state.name.is_empty() {
                                println!("you are not logged in. try :login username pwd");
                            } else {
                                println!("invalid command or parameter");
                            }
                            need_prompt = true;
                        }
                        Some(packet) => {
                            state.rsp_expected = true;
                            rsp_time = Instant::now();
                            if state.chat_sec.send_str(&mut stream, &packet) < 0 {
                                println!("send failed");
                            }
                        }
                    }
                }
            }
        }

        // handle everything that has arrived
        loop {
            match state.chat_sec.receive(&mut stream, None) {
                Recv::Disconnected => {
                    done = true;
                    println!("\nServer Disconnected");
                    break;
                }
                Recv::Packet { text, len } => {
                    need_prompt = state.process_receive(&mut out, len, &text);
                }
                _ => break,
            }
        }
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logged_in(name: &str) -> ChatState {
        let mut s = ChatState::new("127.0.0.1", "4242");
        s.name = name.to_string();
        s
    }

    #[test]
    fn packets_from_lines() {
        let mut s = ChatState::new("127.0.0.1", "4242");
        assert_eq!(s.packet_new("hello"), None); // not logged in
        assert_eq!(
            s.packet_new(":login drew portimer").as_deref(),
            Some("drew,:login,drew portimer")
        );
        let mut s = logged_in("drew");
        assert_eq!(
            s.packet_new("hi all").as_deref(),
            Some("drew,:msg,#all hi all")
        );
        assert_eq!(
            s.packet_new("#birds tweet").as_deref(),
            Some("drew,:msg,#birds tweet")
        );
        assert_eq!(s.topic, "#birds");
        assert_eq!(
            s.packet_new("again").as_deref(),
            Some("drew,:msg,#birds again")
        );
        assert_eq!(
            s.packet_new(":users  dr").as_deref(),
            Some("drew,:users,dr")
        );
        assert_eq!(s.packet_new(":bogus"), None);
    }

    #[test]
    fn bad_logins() {
        let mut s = ChatState::new("127.0.0.1", "4242");
        assert_eq!(s.packet_new(":login drew"), None);
    }

    #[test]
    fn receive_display() {
        let mut s = logged_in("drew");
        let mut out = Vec::new();
        assert!(s.process_receive(&mut out, 0, "alicia,:msg,#all hello"));
        assert_eq!(out, b"\x08 \x08\x08 \x08@alicia: #all hello\n");

        out.clear();
        assert!(!s.process_receive(&mut out, 0, "drew,:users,@drew (online) - hi"));
        assert!(String::from_utf8_lossy(&out).ends_with("@drew (online) - hi\n"));

        out.clear();
        assert!(s.process_receive(&mut out, 0, "drew,:users,200 OK"));
        assert!(out.is_empty());

        out.clear();
        assert!(s.process_receive(&mut out, 0, "drew,:follow,404 NOT FOUND"));
        assert!(String::from_utf8_lossy(&out).ends_with("404 NOT FOUND\n"));
    }

    #[test]
    fn login_reply() {
        let mut s = ChatState::new("127.0.0.1", "4242");
        let mut out = Vec::new();
        s.packet_new(":login drew portimer");
        assert!(s.process_receive(&mut out, 0, "drew,:admin,200 OK"));
        assert_eq!(s.name, "drew");
        assert!(s.admin);
        assert!(String::from_utf8_lossy(&out).ends_with("logged in as drew(admin)\n"));
    }
}
