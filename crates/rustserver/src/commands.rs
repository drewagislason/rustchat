//! The server side of each chat command, ported from `flychat/lib/flyservcmd.c`.
//!
//! [`Server::run_cmd`] picks the function for a command. Each function gets the user who sent
//! the packet, a string to fill in if it builds its own reply, and the packet content (the part
//! after `user,:cmd,`). It returns a [`Status`] telling [`Server::packet_process`] what reply to
//! send. Commands that list things (`:users`, `:topics`, `:following`, `:whoami`) send one
//! packet per line themselves, then return [`Status::Ok`] so the list ends with `200 OK`.
//!
//! Like the C build (its Makefile defines `DEBUG=1`), several commands print debug information
//! on the server console.

use crate::server::{Server, clip};
use rustchat_core::strs::{self, arg_cpy};
use rustchat_core::{CHAT_MSG_SIZE, CHAT_NAME_SIZE, CHAT_PWD_SIZE, CHAT_SZ_STATUS_OK};

/// What a command wants sent back to the user (C: `flyChatStatus_t`). The numbers match the C
/// enum, because verbose output prints them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Reply `user,:cmd,200 OK`.
    Ok = 0,
    /// Reply `user,:cmd,404 NOT FOUND`.
    NotFound = 1,
    /// Reply `user,:cmd,507 INSUFFICIENT STORAGE`.
    Full = 2,
    /// The command built the reply itself; send it as is.
    AsIs = 3,
    /// Send nothing.
    Silent = 4,
}

impl Server {
    /// Runs one command for `user` (C: the `pfnCmd` call through the command table). `cmd` must
    /// be a known command (see [`rustchat_core::cmd::is_cmd`]).
    pub fn run_cmd(&mut self, cmd: &str, user: usize, out: &mut String, content: &str) -> Status {
        match cmd {
            ":login" => self.cmd_login(out, content),
            ":msg" => self.cmd_msg(user, content),
            ":whoami" => self.cmd_whoami(user, out),
            ":setpwd" => self.cmd_setpwd(user, out, content),
            ":setdesc" => self.cmd_setdesc(user, content),
            ":newtopic" => self.cmd_newtopic(user, content),
            ":following" => self.cmd_following(user, out),
            ":follow" => self.cmd_follow(user, content),
            ":unfollow" => self.cmd_unfollow(user, content),
            ":topics" => self.cmd_topics(user, out, content),
            ":users" => self.cmd_users(user, out, content),
            ":create" => self.cmd_create(user, content),
            ":remove" => self.cmd_remove(user, content),
            ":killtopic" => self.cmd_killtopic(user, content),
            ":save" => self.cmd_save(user),
            _ => Status::NotFound,
        }
    }

    /// `:login username pwd`: checks the password (C: `ChatCmdLogin()`).
    ///
    /// On success builds `username,:login,200 OK` (or `:admin` for an administrator) and returns
    /// [`Status::AsIs`]. A bad user name or password gets no reply at all ([`Status::Silent`]).
    /// The password was in fact already checked by the encryption: the packet would not have
    /// decrypted without it.
    fn cmd_login(&mut self, out: &mut String, content: &str) -> Status {
        let (name, rest) = arg_cpy(content, CHAT_NAME_SIZE);
        let (pwd, _) = arg_cpy(rest, CHAT_PWD_SIZE);
        match self.user_find(&name) {
            Some(u) if self.users[u].pwd == pwd => {
                let u = &self.users[u];
                let cmd = if u.admin { ",:admin," } else { ",:login," };
                *out = clip(format!("{}{}{}", u.name, cmd, CHAT_SZ_STATUS_OK));
                Status::AsIs
            }
            _ => Status::Silent,
        }
    }

    /// `:msg {#topic|@user} message`: checks the destination (C: `ChatCmdMsg()`).
    ///
    /// The topic must exist and be followed by the sender (anyone may write to `#admin`), or the
    /// user must exist. Empty messages are refused. If the receiving user is offline, the sender
    /// is told `@user is offline` first. The message itself is delivered afterwards by
    /// [`Server::packet_process`].
    fn cmd_msg(&mut self, user: usize, content: &str) -> Status {
        let (topic, rest) = arg_cpy(content, CHAT_NAME_SIZE);
        let mut topic_ok = false;
        let mut to_user = None;

        if rest.is_empty() {
            return Status::NotFound;
        } else if topic.starts_with('#') {
            if rustchat_core::yaml::topic_find(&self.topics, &topic).is_some()
                && (strs::iequal(&topic, "#admin") || self.user_is_following(user, &topic))
            {
                topic_ok = true;
            }
        } else if let Some(name) = topic.strip_prefix('@') {
            to_user = self.user_find(name);
            topic_ok = to_user.is_some();
        }

        if !topic_ok {
            return Status::NotFound;
        }

        if topic.starts_with('@') && !self.user_is_online(to_user) {
            if let Some(conn) = self.connection_get(Some(user)) {
                let msg = clip(format!(
                    "{},:msg,{} is offline",
                    self.users[user].name, topic
                ));
                self.send_on(conn, &msg);
            }
        }
        Status::Ok
    }

    /// `:whoami`: sends `user,:whoami,@user: description` (C: `ChatCmdWhoAmI()`).
    fn cmd_whoami(&mut self, user: usize, out: &mut String) -> Status {
        let Some(conn) = self.connection_get(Some(user)) else {
            return Status::NotFound;
        };
        let u = &self.users[user];
        *out = clip(format!("{},:whoami,@{}: {}", u.name, u.name, u.description));
        if rustchat_core::verbose() {
            self.user_print(user);
            println!("ChatCmdWhoAmI: sending {out}");
        }
        self.send_on(conn, out);
        Status::Ok
    }

    /// `:setpwd oldPwd newPwd`: changes the password (C: `ChatCmdSetPwd()`).
    ///
    /// The `200 OK` reply is sent with the old key; only then does the connection switch to the
    /// new password as its key. The client switches when it gets the reply.
    fn cmd_setpwd(&mut self, user: usize, out: &mut String, content: &str) -> Status {
        let (old_pwd, rest) = arg_cpy(content, CHAT_PWD_SIZE);
        let (new_pwd, _) = arg_cpy(rest, CHAT_PWD_SIZE);
        if self.users[user].pwd != old_pwd || new_pwd.is_empty() {
            return Status::NotFound;
        }
        let Some(conn) = self.connection_get(Some(user)) else {
            return Status::NotFound;
        };
        *out = clip(format!(
            "{},:setpwd,{}",
            self.users[user].name, CHAT_SZ_STATUS_OK
        ));
        self.send_on(conn, out);

        // only change to the new password AFTER sending the response
        self.users[user].pwd = new_pwd.clone();
        if let Some(c) = self.connections[conn].as_mut() {
            c.chat_sec.pwd_set(&new_pwd);
        }
        Status::Silent
    }

    /// `:setdesc description`: changes the user's description (C: `ChatCmdSetDesc()`).
    fn cmd_setdesc(&mut self, user: usize, content: &str) -> Status {
        self.users[user].description = strs::zcpy(content, CHAT_MSG_SIZE);
        Status::Ok
    }

    /// `:newtopic #topic {:pwd} description`: creates a topic and follows it
    /// (C: `ChatCmdNewTopic()`).
    ///
    /// Note that the password keeps its leading colon, as in C: after `:newtopic #club :secret`,
    /// others join with `:follow #club :secret`.
    fn cmd_newtopic(&mut self, user: usize, content: &str) -> Status {
        let mut pwd = String::new();
        let (topic, mut desc) = arg_cpy(content, CHAT_NAME_SIZE);
        if desc.starts_with(':') {
            let (p, d) = arg_cpy(desc, CHAT_PWD_SIZE);
            pwd = p;
            desc = d;
        }

        println!(":newtopic #topic: {topic}, pwd: {pwd}, desccription {desc}, content {content}");

        // automatically follow if user created topic
        let mut status = self.topic_add(&topic, &pwd, desc);
        if status == Status::Ok {
            status = self.user_follow(user, &topic, &pwd);
        }

        println!("User:");
        self.user_print(user);
        println!("\nTopics:");
        self.topic_print_all();
        status
    }

    /// `:follow #topic {pwd}` (C: `ChatCmdFollow()`).
    fn cmd_follow(&mut self, user: usize, content: &str) -> Status {
        let (topic, rest) = arg_cpy(content, CHAT_NAME_SIZE);
        let (pwd, _) = arg_cpy(rest, CHAT_PWD_SIZE);
        let status = self.user_follow(user, &topic, &pwd);
        self.user_print(user);
        status
    }

    /// `:unfollow #topic` (C: `ChatCmdUnfollow()`).
    fn cmd_unfollow(&mut self, user: usize, content: &str) -> Status {
        let (topic, _) = arg_cpy(content, CHAT_NAME_SIZE);
        let status = if self.user_unfollow(user, &topic) {
            Status::Ok
        } else {
            Status::NotFound
        };
        self.user_print(user);
        status
    }

    /// Formats one line of a topic list: `user,:cmd,#topic  (*)description`, with the topic
    /// padded to the longest topic name and `(*)` marking a password-protected topic.
    fn topic_line(&self, user: usize, cmd: &str, topic: usize, width: usize) -> String {
        let t = &self.topics[topic];
        let star = if t.pwd.is_empty() { "" } else { "(*)" };
        clip(format!(
            "{},{},{:<width$} {}{}",
            self.users[user].name, cmd, t.topic, star, t.description
        ))
    }

    /// `:following`: lists the topics the user follows (C: `ChatCmdFollowing()`).
    fn cmd_following(&mut self, user: usize, out: &mut String) -> Status {
        let Some(conn) = self.connection_get(Some(user)) else {
            return Status::NotFound;
        };
        let width = self.topic_width();
        let following = self.users[user].following.clone();
        for t in following {
            *out = self.topic_line(user, ":following", t, width);
            if rustchat_core::verbose() {
                println!("ChatCmdFollowing: sending {out}");
            }
            self.send_on(conn, out);
        }
        Status::Ok
    }

    /// `:topics {filter}`: lists all topics, or those whose name or description contains the
    /// filter, ignoring case (C: `ChatCmdTopics()`).
    fn cmd_topics(&mut self, user: usize, out: &mut String, content: &str) -> Status {
        let Some(conn) = self.connection_get(Some(user)) else {
            return Status::NotFound;
        };
        let width = self.topic_width();
        let (filter, _) = arg_cpy(content, CHAT_MSG_SIZE);
        for t in 0..self.topics.len() {
            let topic = &self.topics[t];
            let matches = !topic.topic.is_empty()
                && (filter.is_empty()
                    || strs::icontains(&topic.topic, &filter)
                    || strs::icontains(&topic.description, &filter));
            if matches {
                *out = self.topic_line(user, ":topics", t, width);
                println!("ChatCmdTopics: sending {out}");
                self.send_on(conn, out);
            }
        }
        Status::Ok
    }

    /// `:users {filter}`: lists all users, or those whose name or description contains the
    /// filter, ignoring case, marking who is online (C: `ChatCmdUsers()`).
    fn cmd_users(&mut self, user: usize, out: &mut String, content: &str) -> Status {
        let Some(conn) = self.connection_get(Some(user)) else {
            return Status::NotFound;
        };
        let width = self.user_width();
        let (filter, _) = arg_cpy(content, CHAT_MSG_SIZE);
        for u in 0..self.users.len() {
            let other = &self.users[u];
            let matches = !other.name.is_empty()
                && (filter.is_empty()
                    || strs::icontains(&other.name, &filter)
                    || strs::icontains(&other.description, &filter));
            if matches {
                let online = if self.user_is_online(Some(u)) {
                    " (online)"
                } else {
                    ""
                };
                *out = clip(format!(
                    "{},:users,@{:<width$}{} - {}",
                    self.users[user].name, other.name, online, other.description
                ));
                if rustchat_core::verbose() {
                    println!("ChatCmdUsers: sending {out}");
                }
                self.send_on(conn, out);
            }
        }
        Status::Ok
    }

    /// `:create username pwd {:a} description`: administrators create a user
    /// (C: `ChatCmdCreate()`). A third word starting with `:` (normally `:a`) makes the new
    /// user an administrator.
    ///
    /// The C code also treats any description whose *second* character is `a` (such as
    /// "Jack ...") as the admin flag, which looks like a typo for `&&`. This port only accepts
    /// the documented `:a` form.
    fn cmd_create(&mut self, user: usize, content: &str) -> Status {
        let mut status = Status::NotFound;
        if self.users[user].admin {
            let (name, rest) = arg_cpy(content, CHAT_NAME_SIZE);
            let (pwd, mut desc) = arg_cpy(rest, CHAT_PWD_SIZE);
            let mut admin = false;
            if desc.starts_with(':') {
                admin = true;
                desc = arg_cpy(desc, CHAT_NAME_SIZE).1;
            }
            if self.user_create(&name, &pwd, admin, desc).is_some() {
                status = Status::Ok;
            }
        }
        println!("\nUsers:");
        self.user_print_all();
        status
    }

    /// `:remove username`: administrators remove another user (C: `ChatCmdRemove()`). You can't
    /// remove yourself. If the user is online, they are logged out.
    fn cmd_remove(&mut self, user: usize, content: &str) -> Status {
        if !self.users[user].admin {
            return Status::NotFound;
        }
        let (name, _) = arg_cpy(content, CHAT_NAME_SIZE);
        match self.user_find(&name) {
            Some(other) if other != user => {
                self.user_remove(&name);
                Status::Ok
            }
            _ => Status::NotFound,
        }
    }

    /// `:killtopic #topic`: administrators delete a topic (C: `ChatCmdKillTopic()`).
    fn cmd_killtopic(&mut self, user: usize, content: &str) -> Status {
        let (topic, _) = arg_cpy(content, CHAT_NAME_SIZE);
        let status = if self.users[user].admin && self.user_kill_topic(&topic) {
            Status::Ok
        } else {
            Status::NotFound
        };
        println!("\nUsers:");
        self.user_print_all();
        println!("\nTopics:");
        self.topic_print_all();
        status
    }

    /// `:save`: administrators save the YAML files now (C: `ChatCmdSave()`). They are also saved
    /// when the server quits.
    fn cmd_save(&mut self, user: usize) -> Status {
        let u = &self.users[user];
        println!(
            "trying to save yaml files from user {}, admin {}",
            u.name, u.admin as u32
        );
        if u.admin && self.save_yaml() {
            Status::Ok
        } else {
            Status::NotFound
        }
    }
}
