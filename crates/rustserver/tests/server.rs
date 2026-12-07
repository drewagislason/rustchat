//! Integration test: starts the real `rustserver` binary on an ephemeral port and talks to it
//! over TCP with [`ChatSec`], the same way `rustchat` (and the C `flychat`) does.
//!
//! The server runs in its own temporary directory with copies of the sample YAML files, so the
//! test never touches the files in the repository.

use rustchat_core::chatsec::{ChatSec, Recv};
use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Sample users, in the same format as flychat's `src/flyusers.yaml`: drew is an admin.
const USERS_YAML: &str = "\
ChatUsers:
  drew:
    pwd: portimer
    description: Show me the way to go home...
    admin: TRUE
    following:
      - admin
      - all
      - birds
  alicia:
    pwd: cats
    description: an excellent wife, who can find?
    admin: FALSE
    following:
      - all
      - birds
";

/// Sample topics, in the same format as flychat's `src/flytopics.yaml`.
const TOPICS_YAML: &str = "\
ChatTopics:
  admin:
    description: administrators
  all:
    description: everyone
  birds:
    description: anything to do with birds
";
/// Kills the server when the test ends, even if an assert fails.
struct ServerGuard {
    child: Child,
    dir: PathBuf,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Asks the OS for a free TCP port by binding to port 0, then releases it.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind port 0");
    listener.local_addr().unwrap().port()
}

/// Starts rustserver in a fresh temporary directory on `port`.
fn start_server(port: u16) -> ServerGuard {
    let dir = std::env::temp_dir().join(format!("rustserver-test-{}-{}", std::process::id(), port));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("rustusers.yaml"), USERS_YAML).unwrap();
    fs::write(dir.join("rusttopics.yaml"), TOPICS_YAML).unwrap();
    fs::write(
        dir.join("rustchat.yaml"),
        format!("ChatServer:\n  host: 127.0.0.1\n  port: {}\n", port),
    )
    .unwrap();

    let child = Command::new(env!("CARGO_BIN_EXE_rustserver"))
        .arg("127.0.0.1")
        .arg(format!("-p{}", port))
        .current_dir(&dir)
        .stdin(Stdio::piped()) // keep stdin open; the server only reads it after Ctrl-C
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start rustserver");
    ServerGuard { child, dir }
}

/// Connects to the server, retrying until it is listening (up to 5 seconds).
fn connect(port: u16) -> TcpStream {
    let start = Instant::now();
    loop {
        if let Ok(sock) = TcpStream::connect(("127.0.0.1", port)) {
            sock.set_nonblocking(true).unwrap();
            return sock;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "server did not start"
        );
        sleep(Duration::from_millis(50));
    }
}

/// A test client: one socket plus its security state.
struct Client {
    sock: TcpStream,
    sec: ChatSec,
}

impl Client {
    /// Connects and logs in like rustchat does: new nonce, key = password, `:login` packet.
    fn login(port: u16, user: &str, pwd: &str) -> Client {
        let mut client = Client {
            sock: connect(port),
            sec: ChatSec::new(),
        };
        client.sec.user_set(user);
        client.sec.pwd_set(pwd);
        client.sec.nonce_new();
        client.send(&format!("{},:login,{} {}", user, user, pwd));
        client
    }

    /// Sends one plain packet, encrypted.
    fn send(&mut self, text: &str) {
        let ret = self.sec.send_str(&mut self.sock, text);
        assert!(ret > 0, "send failed");
        self.sock.flush().unwrap();
    }

    /// Waits up to `ms` milliseconds for one packet; `None` if nothing arrived.
    fn recv(&mut self, ms: u64) -> Option<String> {
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(ms) {
            match self.sec.receive(&mut self.sock, None) {
                Recv::Packet { text, .. } => return Some(text),
                Recv::Disconnected => return None,
                Recv::Fed => {}
                Recv::NoData | Recv::Error => sleep(Duration::from_millis(10)),
            }
        }
        None
    }
}

#[test]
fn login_chat_and_bad_password() {
    let port = free_port();
    let _server = start_server(port);

    // Admin login gets the `:admin` flag in the reply.
    let mut drew = Client::login(port, "drew", "portimer");
    assert_eq!(drew.recv(3000).as_deref(), Some("drew,:admin,200 OK"));

    let mut alicia = Client::login(port, "alicia", "cats");
    assert_eq!(alicia.recv(3000).as_deref(), Some("alicia,:login,200 OK"));

    // A message to #all reaches the other user, tagged with the sender's name.
    drew.send("drew,:msg,#all hello everyone");
    assert_eq!(drew.recv(3000).as_deref(), Some("drew,:msg,200 OK"));
    let got = alicia.recv(3000).expect("message to #all");
    assert!(
        got.starts_with("drew,") && got.ends_with("#all hello everyone"),
        "got {:?}",
        got
    );

    // A direct message.
    alicia.send("alicia,:msg,@drew lunch?");
    assert_eq!(alicia.recv(3000).as_deref(), Some("alicia,:msg,200 OK"));
    let got = drew.recv(3000).expect("direct message");
    assert!(
        got.starts_with("alicia,") && got.ends_with("@drew lunch?"),
        "got {:?}",
        got
    );

    // :whoami answers with the description.
    alicia.send("alicia,:whoami,");
    assert_eq!(
        alicia.recv(3000).as_deref(),
        Some("alicia,:whoami,@alicia: an excellent wife, who can find?")
    );

    // Wrong password: the server cannot verify the identity and sends nothing back.
    let mut bad = Client::login(port, "drew", "wrongpwd");
    assert_eq!(bad.recv(1500), None);

    // Unknown user: dropped silently too.
    let mut nobody = Client::login(port, "mallory", "x");
    assert_eq!(nobody.recv(1500), None);
}
