//! Server state, the main loop and packet handling, ported from `flychat/src/flyserver.c`.
//!
//! The server holds fixed-size tables, like the C version:
//!
//! - [`Server::users`]: [`CHAT_USER_MAX`] user slots. A slot with an empty name is free.
//! - [`Server::topics`]: [`CHAT_TOPICS_MAX`] topic slots. Users refer to the topics they follow
//!   by slot index, which is the Rust equivalent of the C code's pointers into the topic array.
//! - [`Server::connections`]: [`CHAT_CONNECTION_MAX`] connection slots, each with its own
//!   socket and [`ChatSec`] (keys and receive buffer), and the user logged in on it, if any.
//!
//! The main loop ([`Server::run`]) polls: it accepts new connections, then gives each open
//! connection one chance to receive, and sleeps 5 ms when nothing happened. Received packets go
//! to [`Server::packet_process`], which runs the command (see [`crate::commands`]) and sends the
//! reply. Everything is single-threaded, so no locking is needed.

use crate::commands::Status;
use rustchat_core::chatsec::{ChatSec, Recv};
use rustchat_core::yaml::{self, Topic, User};
use rustchat_core::{CHAT_CONNECTION_MAX, CHAT_NAME_SIZE, CHAT_PACKET_SIZE, CHAT_TOPICS_MAX};
use rustchat_core::{CHAT_HOST, CHAT_MSG_SIZE, CHAT_PORT, CHAT_PWD_SIZE, CHAT_USER_MAX};
use rustchat_core::{cmd, strs};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

/// Cuts a packet to fit the C packet buffer (185 bytes plus the NUL). Every packet the server
/// builds goes through this, so long descriptions are cut exactly where the C code cuts them.
pub fn clip(packet: String) -> String {
    strs::zcpy(&packet, CHAT_PACKET_SIZE)
}

/// One accepted TCP connection (C: `servConnection_t`).
pub struct Connection {
    /// The client's socket, in non-blocking mode.
    pub stream: TcpStream,
    /// The client's address, for printing.
    pub addr: SocketAddr,
    /// Keys, nonce and receive buffer for this connection.
    pub chat_sec: ChatSec,
    /// Index of the user logged in on this connection, if any.
    pub user: Option<usize>,
}

/// The whole server state (C: `flyChatServer_t`).
pub struct Server {
    /// Host to listen on, e.g. `127.0.0.1` or `::1`.
    pub host: String,
    /// Port to listen on, as text, e.g. `4242`.
    pub port: String,
    /// Connection slots; `None` is a free slot.
    pub connections: Vec<Option<Connection>>,
    /// Topic slots; an empty topic name is a free slot.
    pub topics: Vec<Topic>,
    /// User slots; an empty user name is a free slot.
    pub users: Vec<User>,
    /// Where [`Server::next_active`] continues its round-robin walk of the connections.
    active_connection: usize,
}

/// Formats an address as host and port for printing (C: `FlySockAddrHostGet()`).
fn host_port(addr: &SocketAddr) -> (String, u16) {
    (addr.ip().to_string(), addr.port())
}

impl Server {
    /// Makes an empty server with the default host and port (C: `ChatServerNew()`).
    pub fn new() -> Server {
        let mut connections = Vec::new();
        connections.resize_with(CHAT_CONNECTION_MAX, || None);
        Server {
            host: CHAT_HOST.to_string(),
            port: CHAT_PORT.to_string(),
            connections,
            topics: vec![Topic::default(); CHAT_TOPICS_MAX],
            users: vec![User::default(); CHAT_USER_MAX],
            active_connection: 0,
        }
    }

    // ----------------------------------------------------------------------------------------
    // Connections
    // ----------------------------------------------------------------------------------------

    /// Prints all open connections (C: `ConnectionPrintAll()`), for verbose output.
    pub fn connection_print_all(&self) {
        for (i, conn) in self.connections.iter().enumerate() {
            if let Some(conn) = conn {
                let (host, port) = host_port(&conn.addr);
                let name = conn
                    .user
                    .map(|u| self.users[u].name.as_str())
                    .unwrap_or("???");
                println!("{i}: {host} port {port} user {name}");
            }
        }
    }

    /// Adds a new connection in the first free slot (C: `ConnectionAdd()`). Returns `false` if
    /// all slots are in use.
    fn connection_add(&mut self, stream: TcpStream, addr: SocketAddr) -> bool {
        let Some(slot) = self.connections.iter().position(|c| c.is_none()) else {
            return false;
        };
        let (host, port) = host_port(&addr);
        println!("accepted connection from {host}:{port}");
        self.connections[slot] = Some(Connection {
            stream,
            addr,
            chat_sec: ChatSec::new(),
            user: None,
        });
        true
    }

    /// Returns the next open connection after the last one returned, or `None` (and starts over)
    /// after the last one (C: `ConnectionNextActive()`).
    fn next_active(&mut self) -> Option<usize> {
        while self.active_connection < self.connections.len() {
            let i = self.active_connection;
            self.active_connection += 1;
            if self.connections[i].is_some() {
                return Some(i);
            }
        }
        self.active_connection = 0;
        None
    }

    /// Returns the first connection on which `user` is logged in, if any
    /// (C: `FlyChatConnectionGetAddr()`).
    ///
    /// Note that a user can be logged in on more than one connection; like the C server, direct
    /// replies and messages then all go to the first one.
    pub fn connection_get(&self, user: Option<usize>) -> Option<usize> {
        let user = user?;
        self.connections
            .iter()
            .position(|c| c.as_ref().is_some_and(|c| c.user == Some(user)))
    }

    /// Closes a connection and frees its slot (C: `ConnectionClose()`).
    fn connection_close(&mut self, conn: usize) {
        self.connections[conn] = None;
    }

    /// Records that `user` logged in on connection `conn` (C: `ConnectionSetUser()`).
    fn connection_set_user(&mut self, conn: usize, user: usize) {
        if let Some(c) = self.connections[conn].as_mut() {
            c.user = Some(user);
        }
    }

    /// Logs `user` out of every connection it is on and tells the client with a `:logout`
    /// packet (C: `ConnectionRemoveUser()`). Used when an administrator removes a user.
    fn connection_remove_user(&mut self, user: usize) {
        let name = self.users[user].name.clone();
        for i in 0..self.connections.len() {
            let on_this = self.connections[i]
                .as_ref()
                .is_some_and(|c| c.user == Some(user));
            if on_this {
                println!("FlyChatConnectionRemoveUser {name}, connection {i} ");
                if let Some(c) = self.connections[i].as_mut() {
                    c.user = None;
                }
                // The trailing newline is part of the C message.
                let out = clip(format!("{name},:logout,Admin logged out {name}\n"));
                println!("{out}");
                self.send_on(i, &out);
            }
        }
    }

    /// Sends a text packet on connection `conn`, encrypted with that connection's key and nonce
    /// (C: `FlyChatSecSend()`). Returns the bytes sent, 0 if too big, or -1 on error.
    pub fn send_on(&mut self, conn: usize, text: &str) -> i32 {
        match self.connections[conn].as_mut() {
            Some(c) => c.chat_sec.send_str(&mut c.stream, text),
            None => -1,
        }
    }

    // ----------------------------------------------------------------------------------------
    // Users
    // ----------------------------------------------------------------------------------------

    /// Finds a user by name, ignoring case (C: `FlyChatUserFind()`).
    ///
    /// Unlike the C version, an empty name never matches a free slot.
    pub fn user_find(&self, name: &str) -> Option<usize> {
        if name.is_empty() {
            return None;
        }
        self.users.iter().position(|u| strs::iequal(&u.name, name))
    }

    /// Creates a user in the first free slot (C: `FlyChatUserCreate()`). The new user follows
    /// `#all`, and `#admin` too if an administrator. Returns `None` if the user already exists,
    /// the name is empty, or there is no free slot.
    pub fn user_create(&mut self, name: &str, pwd: &str, admin: bool, desc: &str) -> Option<usize> {
        if name.is_empty() || self.user_find(name).is_some() {
            return None;
        }
        let slot = self.users.iter().position(|u| u.name.is_empty())?;
        println!("found empty user slot {slot}");
        let mut user = User {
            name: strs::zcpy(name, CHAT_NAME_SIZE),
            pwd: strs::zcpy(pwd, CHAT_PWD_SIZE),
            description: strs::zcpy(desc, CHAT_MSG_SIZE),
            admin,
            ..User::default()
        };
        if let Some(t) = yaml::topic_find(&self.topics, "#all") {
            user.following.push(t);
        }
        if admin {
            if let Some(t) = yaml::topic_find(&self.topics, "#admin") {
                user.following.push(t);
            }
        }
        self.users[slot] = user;
        Some(slot)
    }

    /// Removes a user, logging it out first if online (C: `FlyChatUserRemove()`).
    pub fn user_remove(&mut self, name: &str) {
        if let Some(u) = self.user_find(name) {
            self.connection_remove_user(u);
            self.users[u] = User::default();
        }
    }

    /// Makes `user` follow `topic`, checking the topic's password (C: `FlyChatUserFollow()`).
    ///
    /// Returns [`Status::NotFound`] if there is no such topic or the password is wrong, and
    /// [`Status::Full`] if the user already follows the maximum number of topics. Like the C
    /// server, following a topic twice lists it twice.
    pub fn user_follow(&mut self, user: usize, topic: &str, pwd: &str) -> Status {
        let Some(t) = yaml::topic_find(&self.topics, topic) else {
            return Status::NotFound;
        };
        let topic_pwd = &self.topics[t].pwd;
        if !topic_pwd.is_empty() && topic_pwd != pwd {
            return Status::NotFound;
        }
        if self.users[user].following.len() < CHAT_TOPICS_MAX {
            self.users[user].following.push(t);
            Status::Ok
        } else {
            Status::Full
        }
    }

    /// Is `user` logged in on any connection (C: `FlyChatUserIsOnline()`)?
    pub fn user_is_online(&self, user: Option<usize>) -> bool {
        self.connection_get(user).is_some()
    }

    /// Prints all users (C: `FlyChatUserPrintAll()`).
    pub fn user_print_all(&self) {
        for u in 0..self.users.len() {
            if !self.users[u].name.is_empty() {
                self.user_print(u);
            }
        }
    }

    /// Prints one user like `drew(a) A really great guy - following: #admin, #all`
    /// (C: `FlyChatUserPrint()`).
    pub fn user_print(&self, user: usize) {
        let u = &self.users[user];
        let following: Vec<&str> = u
            .following
            .iter()
            .map(|&t| self.topics[t].topic.as_str())
            .collect();
        println!(
            "{}{} {} - following: {}",
            u.name,
            if u.admin { "(a)" } else { "" },
            u.description,
            following.join(", ")
        );
    }

    /// Does `user` follow `topic` (ignoring case) (C: `FlyChatUserIsFollowing()`)?
    pub fn user_is_following(&self, user: usize, topic: &str) -> bool {
        self.users[user]
            .following
            .iter()
            .any(|&t| strs::iequal(&self.topics[t].topic, topic))
    }

    /// Stops `user` following `topic` (C: `FlyChatUserUnfollow()`). Returns `false` if the user
    /// wasn't following it.
    pub fn user_unfollow(&mut self, user: usize, topic: &str) -> bool {
        let pos = self.users[user]
            .following
            .iter()
            .position(|&t| strs::iequal(&self.topics[t].topic, topic));
        match pos {
            Some(i) => {
                self.users[user].following.remove(i);
                true
            }
            None => false,
        }
    }

    /// Deletes a topic: every user stops following it, then its slot is freed
    /// (C: `FlyChatUserKillTopic()`). Returns `false` if there is no such topic.
    pub fn user_kill_topic(&mut self, topic: &str) -> bool {
        if !topic.starts_with('#') || topic.len() < 2 {
            return false;
        }
        for u in 0..self.users.len() {
            if !self.users[u].name.is_empty() {
                self.user_unfollow(u, topic);
            }
        }
        match yaml::topic_find(&self.topics, topic) {
            Some(t) => {
                self.topics[t] = Topic::default();
                true
            }
            None => false,
        }
    }

    /// Length of the longest user name, for lining up the `:users` list
    /// (C: `FlyChatUserWidth()`).
    pub fn user_width(&self) -> usize {
        self.users.iter().map(|u| u.name.len()).max().unwrap_or(0)
    }

    // ----------------------------------------------------------------------------------------
    // Topics
    // ----------------------------------------------------------------------------------------

    /// Length of the longest topic name, for lining up the topic lists
    /// (C: `FlyChatTopicWidth()`).
    pub fn topic_width(&self) -> usize {
        self.topics.iter().map(|t| t.topic.len()).max().unwrap_or(0)
    }

    /// Adds a new topic (C: `FlyChatTopicAdd()`). `topic` must start with `#` and have at least
    /// one more character, and not exist yet; otherwise [`Status::NotFound`].
    ///
    /// If every slot is taken, nothing is added but [`Status::Ok`] is still returned, as in C.
    /// The `:newtopic` command then fails to follow the missing topic and replies 404.
    pub fn topic_add(&mut self, topic: &str, pwd: &str, desc: &str) -> Status {
        if topic.len() < 2 || !topic.starts_with('#') {
            return Status::NotFound;
        }
        if yaml::topic_find(&self.topics, topic).is_some() {
            return Status::NotFound;
        }
        println!("adding new topic {topic}");
        if let Some(slot) = self.topics.iter().position(|t| t.topic.is_empty()) {
            println!("found empty topic slot {slot}");
            self.topics[slot] = Topic {
                topic: strs::zcpy(topic, CHAT_NAME_SIZE),
                pwd: strs::zcpy(pwd, CHAT_PWD_SIZE),
                description: strs::zcpy(desc, CHAT_MSG_SIZE),
            };
        }
        Status::Ok
    }

    /// Prints all topics like `#hidden (pwd)password protected` (C: `FlyChatTopicPrintAll()`).
    pub fn topic_print_all(&self) {
        for t in self.topics.iter().filter(|t| !t.topic.is_empty()) {
            let pwd = if t.pwd.is_empty() {
                String::new()
            } else {
                format!("({})", t.pwd)
            };
            println!("{} {}{}", t.topic, pwd, t.description);
        }
    }

    // ----------------------------------------------------------------------------------------
    // Messages and packets
    // ----------------------------------------------------------------------------------------

    /// Delivers a `:msg` packet (C: `ChatServSendMsg()`).
    ///
    /// For `@user`, the packet goes to that user if online, or is saved as the user's last
    /// message (delivered at the next login) if not. For `#topic`, it goes to every logged-in
    /// user following the topic, except the sender. The packet is forwarded unchanged, so the
    /// receivers see who sent it. Returns `false` if the destination wasn't valid.
    fn send_msg(&mut self, from_user: usize, msg: &str) -> bool {
        let verbose = rustchat_core::verbose();
        let mut worked = true;
        let mut n_sent = 0;

        if verbose {
            println!(
                "ChatServSendMsg(FromUser:{}, szMsg:{})",
                self.users[from_user].name, msg
            );
        }

        let (_, _, content) = cmd::parse_packet(msg);
        let content = content.unwrap_or("");
        let (topic, _) = strs::arg_cpy(content, CHAT_NAME_SIZE);
        if verbose {
            println!("szTopic {topic}, pszContent {content}");
        }

        if let Some(to_name) = topic.strip_prefix('@') {
            // direct to another user
            let to_user = self.user_find(to_name);
            if let Some(conn) = self.connection_get(to_user) {
                if self.send_on(conn, msg) < 0 {
                    if verbose {
                        println!("FlyChatSecSend() Failed");
                    }
                    worked = false;
                } else {
                    n_sent += 1;
                    if verbose {
                        println!("Sent {} to {}", msg, to_name);
                    }
                }
            } else if let Some(u) = to_user {
                // destination user is offline: keep the message for the next login
                self.users[u].last_msg = strs::zcpy(msg, CHAT_PACKET_SIZE);
                if verbose {
                    println!("user {} offline, saving: {}", self.users[u].name, msg);
                }
            } else {
                worked = false;
                if verbose {
                    print!("user not found"); // no newline in the C code either
                }
            }
        } else if topic.starts_with('#') {
            // to every online follower of the topic, except the sender
            for i in 0..self.connections.len() {
                let Some(user) = self.connections[i].as_ref().and_then(|c| c.user) else {
                    continue;
                };
                // Like C, send on the user's first connection.
                let conn = self.connection_get(Some(user));
                if user != from_user && self.user_is_following(user, &topic) {
                    let conn = conn.unwrap_or(i);
                    if self.send_on(conn, msg) < 0 {
                        if verbose {
                            println!("FlyChatSecSend() Failed");
                        }
                        worked = false;
                    } else {
                        n_sent += 1;
                        if verbose {
                            println!("Sent '{}' to {}", msg, self.users[user].name);
                        }
                    }
                }
            }
        } else {
            worked = false;
        }

        println!("Sent {n_sent} messages");
        worked
    }

    /// Handles one received packet `user,:cmd,content` from connection `conn`
    /// (C: `PacketProcess()`).
    ///
    /// Packets from unknown users are ignored. Otherwise the command runs and the sender gets a
    /// reply: either one the command built (login) or `user,:cmd,200 OK` (or 404/507). A
    /// successful `:msg` is then delivered to its receivers. `len` is the decrypted length, only
    /// used for verbose output.
    pub fn packet_process(&mut self, conn: usize, packet: &str, len: usize) {
        let (name, cmd_name, content) = cmd::parse_packet(packet);
        let user = self.user_find(&name);
        let known_cmd = cmd::is_cmd(&cmd_name);

        if rustchat_core::verbose() {
            let (host, port) = match self.connections[conn].as_ref() {
                Some(c) => host_port(&c.addr),
                None => (String::new(), 0),
            };
            println!("received len {len}, '{packet}' from {host}, port {port}");
            println!(
                "user {}, content {}",
                user.map(|u| self.users[u].name.as_str())
                    .unwrap_or("(null)"),
                content.unwrap_or("(null)")
            );
        }

        // Only packets from known users with a content part are handled. (The C server would
        // crash on a known user with no content; this one ignores the packet.)
        let (Some(user), Some(content)) = (user, content) else {
            return;
        };

        let mut rsp = String::new();
        let mut status = Status::NotFound;
        if known_cmd {
            status = self.run_cmd(&cmd_name, user, &mut rsp, content);

            // login is handled specially
            if cmd_name == ":login" {
                if status == Status::AsIs {
                    self.connection_set_user(conn, user);
                    let addr = self.connections[conn].as_ref().map(|c| host_port(&c.addr));
                    let (host, port) = addr.unwrap_or_default();
                    println!("@{} logged in at {host}:{port}", self.users[user].name);
                    self.send_on(conn, &rsp);

                    // if a message is waiting, send that too (but only once)
                    if !self.users[user].last_msg.is_empty() {
                        let last = std::mem::take(&mut self.users[user].last_msg);
                        println!("len szLastMsg {}, '{}'", last.len(), last);
                        self.send_on(conn, &last);
                    }
                }
                status = Status::Silent;
            }
        }

        // standard replies: user,:cmd,200 OK
        if status != Status::Silent && status != Status::AsIs {
            let prefix = &packet[..packet.len() - content.len()];
            let code = match status {
                Status::Ok => rustchat_core::CHAT_SZ_STATUS_OK,
                Status::Full => rustchat_core::CHAT_SZ_STATUS_FULL,
                _ => rustchat_core::CHAT_SZ_STATUS_NOT_FOUND,
            };
            rsp = format!("{prefix}{code}");
        }

        if rustchat_core::verbose() {
            println!("status {}, szRsp '{}'\nConnections:", status as u32, rsp);
            self.connection_print_all();
        }

        if status != Status::Silent {
            if self.send_on(conn, &rsp) < 0 {
                println!("FlySockSend() Failed");
            }

            // :msg also goes to 0-n other users
            if cmd_name == ":msg" {
                if status != Status::Ok {
                    // As in C, a message to exactly "#admin" is always delivered.
                    let (topic, _) = strs::arg_cpy(content, CHAT_NAME_SIZE);
                    if topic == "#admin" {
                        status = Status::Ok;
                    }
                }
                if status == Status::Ok {
                    self.send_msg(user, packet);
                }
            }
        }
    }

    /// Saves the topic, user and config YAML files (C: `FlyChatServerSaveYaml()`). Returns
    /// `true` only if all three were written.
    pub fn save_yaml(&self) -> bool {
        let topics = yaml::topics_save(yaml::TOPICS_FILE, &self.topics);
        let users = yaml::users_save(yaml::USERS_FILE, &self.users, &self.topics);
        let main = yaml::chat_save(yaml::CHAT_FILE, &self.host, &self.port);
        topics && users && main
    }

    /// Opens the listening socket (C: `FlySockNew(..., FLY_SOCK_SERVER)`), printing the same
    /// messages as the C library on failure.
    fn listen(&self) -> Option<TcpListener> {
        let Some(addr) = rustchat_core::resolve(&self.host, &self.port) else {
            println!("Socket Failed");
            println!("No Socket");
            return None;
        };
        // std sets SO_REUSEADDR on Unix, like the C code does.
        match TcpListener::bind(addr) {
            Ok(listener) => Some(listener),
            Err(_) => {
                println!("No Socket");
                None
            }
        }
    }

    /// The server main loop (C: `ChatServer()`). Only returns (with 1) if the socket can't be
    /// opened; otherwise the program ends from the Ctrl-C prompt.
    ///
    /// One difference from C: the C loop never sleeps while any client is connected, so it uses
    /// a whole CPU core. This loop sleeps 5 ms whenever nothing was received or accepted.
    pub fn run(&mut self) -> i32 {
        println!("rustserver host {}, port {}, TCP", self.host, self.port);
        println!("\nWaiting for user commands...");

        let Some(listener) = self.listen() else {
            println!("Couldn't listen host {}, port {}", self.host, self.port);
            return 1;
        };
        if listener.set_nonblocking(true).is_err() {
            println!("Couldn't listen host {}, port {}", self.host, self.port);
            return 1;
        }
        yaml::chat_save(yaml::CHAT_FILE, &self.host, &self.port);

        loop {
            crate::check_ctrl_c(self);
            let mut activity = false;

            // look for incoming connections to add
            if let Ok((stream, addr)) = listener.accept() {
                activity = true;
                let _ = stream.set_nonblocking(true);
                if !self.connection_add(stream, addr) {
                    println!("Connections full, dropping connection");
                }
            }

            // process any incoming commands on open connections
            self.active_connection = 0;
            while let Some(conn) = self.next_active() {
                let users = &self.users;
                let lookup = |name: &str| -> Option<String> {
                    users
                        .iter()
                        .find(|u| !u.name.is_empty() && strs::iequal(&u.name, name))
                        .map(|u| u.pwd.clone())
                };
                let Some(c) = self.connections[conn].as_mut() else {
                    continue;
                };
                let got = c.chat_sec.receive(&mut c.stream, Some(&lookup));
                match got {
                    Recv::Disconnected => {
                        println!("connection closed");
                        self.connection_close(conn);
                    }
                    Recv::Packet { text, len } => {
                        activity = true;
                        self.packet_process(conn, &text, len);
                    }
                    Recv::Fed => activity = true,
                    Recv::NoData | Recv::Error => {}
                }
            }

            if !activity {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}
