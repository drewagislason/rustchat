# rustchat

`rustchat` is an encrypted text chat client and `rustserver` is the server that passes messages
between clients and verifies who each client is. Both are written in Rust. They are ports of the C
programs `flychat` and `flyserver` from <https://github.com/drewagislason/flychat>. They look and
behave the same and use the same wire protocol, so you can mix them: `rustchat` works with
`flyserver`, and `flychat` works with `rustserver`.

## Layout

This is a Cargo workspace with three crates:

- `crates/rustchat-core`: shared library used by both programs. It has the encrypted packet
  format (`sec`, `chatsec`), the command table and packet parsing (`cmd`), the YAML files
  (`yaml`) and small string helpers (`strs`).
- `crates/rustserver`: the server (`main.rs` for the command line and Ctrl-C, `server.rs` for
  connections, users, topics and the main loop, and `commands.rs` for the `:commands`).
- `crates/rustchat`: the client (`main.rs` for the command line, `client.rs` for the chat loop,
  `prompt.rs` for line editing and `term.rs` for raw terminal mode and keys).

Run `cargo doc --no-deps --open` to read the API documentation.

## Building and testing

You need the latest stable Rust (<https://rustup.rs>). It builds on macOS and Linux. Run these
from the top-level folder:

```sh
cargo build                 # debug build: target/debug/rustserver and target/debug/rustchat
cargo build --release       # optimized build: target/release/...
cargo test                  # unit tests plus an integration test that starts rustserver
cargo clippy --workspace --all-targets -- -D warnings   # lint
cargo fmt --all --check     # check formatting
cargo doc --no-deps         # API documentation in target/doc
cargo run -p rustserver     # run the server
cargo run -p rustchat       # run the client
cargo clean                 # delete target/ (like make clean)
```

Dependencies (all pure Rust, no system libraries):

- `aes`: the AES-256 block cipher. The CTR mode on top of it is written out by hand in
  `rustchat-core/src/sec.rs` so it matches the C code exactly.
- `libc`: the POSIX terminal (termios) and signal calls for raw keyboard input and Ctrl-C. These
  work the same on macOS and Linux.

The YAML files are read and written by a small line-based parser rather than a YAML library. The
files are simple, unquoted, and line-based, and a real YAML library would read some values
differently (for example a description containing `: `, or values like `yes` or `123`) and would
write the files back differently from the C programs.

## rustchat client

rustchat lets you send single line messages to your colleagues and friends who are currently
logged into a rustserver (or flyserver). It is not trying to replace iMessage or Instagram. It is
just a quick way to talk in an office, or with friends across the world who happen to be logged in
at the same time.

When a user logs in, the last message sent to that user while they were away is sent to them.

Messages are sent to #topics, which are like message boards. Messages are received by all users
following a #topic (but not by the sender, who already knows what they sent).

The default #topic after login is #all, which is all users logged in. You can also send messages to
the #admin topic if you want to contact only administrators. All other #topics are invented by
users. Topics are not case sensitive: #BIRDS is the same as #birds or #Birds.

You can connect rustchat to any rustserver or flyserver (host and port, IPv6 or IPv4). The
command line help is shown below. With no options, the host and port come from `rustchat.yaml`.

```
$ rustchat --help
rustchat [host] [-p#]

host   e.g. ::1 or 172.16.14.214
-p#    e.g. -p4242
-v     verbose
```

The prompt tells you which topic or user you are sending to. If none is shown, you are sending to
#all (or you are not logged in yet).

A basic session is shown below. Press Ctrl-C to exit.

```
$ rustchat

Host 127.0.0.1, port 4242, type 1

Welcome to rustchat. Log-in by typing `:login user pwd`
Server ip 127.0.0.1, port 4242, IPv4
Enter ? for help, Ctrl+C to exit

> :login drew portimer
logged in as drew(admin)
> hello everyone
@alicia: #birds tweet tweet
> #birds send this message to topic #birds
#birds> #all
>
```

You can also send a message straight to one user with the `@username` prefix. It works like a
topic, but no one else can follow user names.

```
> @alicia Sounds good!
@alicia: @drew lunch?
@alicia>
```

Line editing keys: Left/Right, Home/End (or Ctrl-A/Ctrl-E), Backspace, Delete, Ctrl-K (delete to
end of line), Esc (clear the line), Up (recall the last line you sent) and Down (clear the line).
Type `?` for help.

You receive messages from all #topics you are following. You can follow and unfollow any #topics
you wish. Some #topics are private and need a password to follow. These features are reached with
commands.

Commands are a special kind of message. They begin with a colon `:` followed by parameters, some
of which are {optional}.

Command    | Priv  | Parameter(s)               | Description
---------- | ----- | -------------------------- | -----------
:login     | all   | username pwd               | logs user into the server
:msg       | all   | {#topic} message           | send message
:whoami    | all   |                            | describes logged in user
:setpwd    | all   | oldPwd newPwd              | sets a new password
:setdesc   | all   | description                | set a new description for user
:newtopic  | all   | #topic {:pwd} description  | create a #topic, with optional password
:following | all   |                            | list #topics you are following
:follow    | all   | #topic {pwd}               | follow a #topic, may need password
:unfollow  | all   | #topic                     | stop following a #topic
:topics    | all   | {filter}                   | find #topics you might want to follow
:users     | all   | {filter}                   | find @users you might want to chat with

Any user can create new #topics. To make one private, give it a password; otherwise it is public.
Even admins can't follow private #topics unless they know the password. Only an admin can kill
(delete) #topics.

## Admin commands

Administrators have some extra commands:

Command    | Priv  | Parameter(s)                  | Description
---------- | ----- | ----------------------------- | -----------
:create    | admin | username pwd {:a} description | creates a user (`:a` makes an admin)
:remove    | admin | username                      | removes a user
:killtopic | admin | #topic                        | deletes a topic
:save      | admin |                               | saves user and topic YAML files

## rustserver

rustserver keeps track of users, topics and passwords. It receives each message and passes it on
to all logged-in users who should get it. Admin status is set in the users YAML file on the
server, so rustchat is only as secure as your server. Only admins can add users, so this is not a
self-signup chat.

```
$ rustserver --help
rustserver [host] [-p#]

host   e.g. 192.168.4.20 or ::1
-p#    port e.g. -p4242
-v     verbose
```

As in flyserver, the help is printed after the YAML files are loaded, so the loaded topics and
users are printed first. Press Ctrl-C in the server window to quit; it asks
`Do you really want to quit? [y/n]` and saves the YAML files if you answer `y`.

## YAML files

The files have the same format as flychat's; only the names changed. rustserver reads and writes
`rustusers.yaml` and `rusttopics.yaml` in the current folder. To move a flyserver setup over,
copy `flyusers.yaml` to `rustusers.yaml` and `flytopics.yaml` to `rusttopics.yaml`.

`rustusers.yaml`:

```
ChatUsers:
  drew:
    pwd: portimer
    description: A really great guy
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
```

`rusttopics.yaml`:

```
ChatTopics:
  admin:
    description: administrators
  all:
    description: everyone
  hidden:
    pwd: pwd
    description: password protected
```

Both programs also use `rustchat.yaml` for the server host and port (flychat: `flychat.yaml`).
The client saves it on exit, so the last host and port you used become the default.

```
ChatServer:
  host: 192.168.1.102
  port: 4242
```

## Packet format

The plain packet is `user,cmd,content`, where `content` depends on the command. The server status
codes are `200 OK`, `404 NOT FOUND` and `507 INSUFFICIENT STORAGE` (the server is full).

```
user,:login,user pwd                ->
                                    <- user,:login,200 OK   (or user,:admin,200 OK)
user,:msg,#all hello world          ->
                                    <- user,:msg,200 OK
                                    <- user2,:msg,#birds hello back
user,:msg,#badtopic hello           ->
                                    <- user,:msg,404 NOT FOUND
user,:whoami,                       ->
                                    <- user,:whoami,@user: description
```

Every packet is encrypted with AES-256 in CTR mode. The key is the user's password. A random
nonce is picked at each `:login`, so the same message is encrypted differently each session. A
message sent to many users is decrypted by the server and encrypted again with each receiver's
key. The byte layout on the wire is described in `crates/rustchat-core/src/sec.rs` (and in
`cargo doc`). If the server can't decrypt a login (wrong password or unknown user) it does not
reply, and the client prints `Failed to login`.

## Differences from flychat

The programs print the same text as flychat and flyserver, byte for byte, except:

- The programs print their own names (`rustchat`, `rustserver`) where the C programs print
  `flychat`, `flyserver`.
- File names: `rustchat.yaml`, `rustusers.yaml` and `rusttopics.yaml` instead of `flychat.yaml`,
  `flyusers.yaml` and `flytopics.yaml`. The format is the same.
- Missing files: flychat and flyserver crash (segmentation fault) if `flychat.yaml` or the server
  YAML files are missing. rustchat uses defaults if `rustchat.yaml` is missing; rustserver prints
  `Couldn't read rustusers.yaml` (or `rusttopics.yaml`), shows the (empty) loaded lists and
  exits with status 1.
- CPU use: the flyserver loop never sleeps while clients are connected, so it keeps one CPU core
  busy. rustserver sleeps 5 ms when nothing happened. flychat spins if stdin is not a terminal;
  rustchat sleeps 100 ms.
- Ctrl-C in the server: the C signal handler asks the question itself. rustserver's handler only
  sets a flag and the question is asked from the main loop, which is the safe way to do it. What
  you see is the same.
- Bugs that crash or misbehave in C are fixed:
  - A packet from a known user with no content part is ignored (C crashes).
  - A user with an empty name can't be found or created (C could match a free user slot).
  - `:create` makes an admin only when the description starts with a word beginning with `:`
    such as `:a`. C also made an admin of anyone whose description had `a` as its second letter.
- The port must be a number (C also accepted service names such as `http`).
- Neither program has a version option (`--version` prints `bad parameter`), same as C.

Things kept the same on purpose, even though they look odd: the `szLine` lines printed when
reading `rustchat.yaml`, the debug lines the server prints, the `ALERT!` message and hex dump
when a packet fails to decrypt (it is only printed when the first decrypted byte happens not to be
printable, which is random), passwords cut to 22 characters when loaded, and `:newtopic` keeping
the `:` in a topic password.
