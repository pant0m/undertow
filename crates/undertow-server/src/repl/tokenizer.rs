pub(crate) const MAIN_COMMANDS: &[&str] = &[
    "use",
    "detail",
    "topo",
    "tunnels",
    "status",
    "help",
    "exit",
    "back",
    "identity",
    "revoke",
    "revoked",
    "fleet-roots",
    "enroll-token",
    "issue-cert",
    "fleet-snapshot",
    "fleet-import",
    "rotate-identity",
];

pub(crate) const ATTACHED_MAIN_COMMANDS: &[&str] = &[
    "use",
    "detail",
    "topo",
    "tunnels",
    "status",
    "help",
    "detach",
    "exit",
    "shutdown-server",
    "back",
    "identity",
    "revoke",
    "revoked",
    "fleet-roots",
    "enroll-token",
    "issue-cert",
    "fleet-snapshot",
    "fleet-import",
    "rotate-identity",
];

pub(crate) const NODE_COMMANDS: &[&str] = &[
    "help",
    "status",
    "shell",
    "ssh",
    "listen",
    "connect",
    "socks",
    "stopsocks",
    "forward",
    "stopforward",
    "backward",
    "stopbackward",
    "upload",
    "download",
    "sshtunnel",
    "addmemo",
    "delmemo",
    "shutdown",
    "topo",
    "detail",
    "back",
    "use",
    "exit",
];

pub(crate) const ATTACHED_NODE_COMMANDS: &[&str] = &[
    "help",
    "status",
    "shell",
    "ssh",
    "listen",
    "connect",
    "socks",
    "stopsocks",
    "forward",
    "stopforward",
    "backward",
    "stopbackward",
    "upload",
    "download",
    "sshtunnel",
    "addmemo",
    "delmemo",
    "shutdown",
    "topo",
    "detail",
    "back",
    "use",
    "detach",
    "exit",
    "shutdown-server",
];

pub const PROMPT_EXIT: &str = "[*] Do you really want to exit undertow?(y/n): ";
pub const PROMPT_DETACH: &str =
    "[*] Detach from undertow-server console? (daemon keeps running) (y/n): ";
pub const PROMPT_SHUTDOWN_SERVER: &str =
    "[*] Do you really want to SHUTDOWN the resident undertow-server daemon?(y/n): ";
pub const PROMPT_STOP_SOCKS: &str = "[*] Do you really want to shutdown socks?(y/n): ";
pub const PROMPT_STOP_FORWARD: &str = "[*] Do you really want to shutdown forward?(y/n): ";
pub const PROMPT_STOP_BACKWARD: &str = "[*] Do you really want to shutdown backward?(y/n): ";
pub const PROMPT_LISTEN_MODE: &str =
    "[*] Please choose the mode(1.Normal passive/2.IPTables Reuse/3.SOReuse): ";
pub const PROMPT_LISTEN_ADDR: &str = "[*] Please input the [ip:]<port> : ";
pub const PROMPT_SSH_METHOD: &str =
    "[*] Please choose the auth method(1.username/password 2.certificate): ";
pub const PROMPT_SSH_USERNAME: &str = "[*] Please enter the username: ";
pub const PROMPT_SSH_PASSWORD: &str = "[*] Please enter the password: ";
pub const PROMPT_SSH_PRIVKEY: &str = "[*] Please enter the filepath of the privkey: ";
pub const PROMPT_STOP_CHOICE: &str = "[*] Please choose one to close: ";

pub const MAIN_HELP: &str = r#"Main panel commands:
  detail                      Show all online nodes (id, uuid, parent, ip, user, host, memo)
  topo                        Show ASCII topology tree
  use <id|uuid>               Enter node panel for a node (e.g. 'use 0')
  tunnels / status            Show all active tunnels and traffic statistics
  identity                    Show this server's Ed25519 public key (for node --server-pubkey)
  revoke <id|uuid>            Revoke a compromised node (persisted if revocation file configured)
  revoked                     List revoked node UUIDs and public keys
  fleet-roots                 List trusted fleet root public keys
  enroll-token <out> [ttl] [scopes]  Issue one-time enrollment token (0600)
  issue-cert <pubkey> <out> [ttl] [scopes]  Issue node cert bundle (0600)
  fleet-snapshot <out>        Export signed fleet snapshot for cold standby
  fleet-import <path>         Import signed fleet snapshot
  rotate-identity <new_id> <out_record> [grace_secs]  Issue dual-signed root rotation
  help                        Show this help
  exit / quit                 Confirm (y/n) before exiting undertow-server (or 'exit y')"#;

pub const ATTACHED_HELP_FOOTER: &str = r#"
Attached daemon console commands:
  detach                      Detach this console immediately (daemon and all tunnels keep running)
  exit / quit [y]             Detach this console (daemon and all tunnels keep running)
  shutdown-server [y]         Stop the resident undertow-server daemon and close all links"#;

pub const NODE_HELP: &str = r#"Node panel commands:
  status                                   Show socks / forward / backward status on this node
  shell                                    Start an interactive remote shell session (type 'exit' to leave)
  ssh <ip:port>                            Connect via SSH (prompts for auth method, username, password/key)
  ssh <ip:port> <user> <pass>              Start SSH session with password auth (no prompts)
  ssh <ip:port> 1 <user> <pass>            Same (explicit menu auth method 1 = password)
  ssh <ip:port> 2 <user> <keyfile>         Start SSH session with private key auth
  listen                                   Prompt for listener mode (1.Normal/2.IPTables/3.SOReuse) and port
  listen <port|ip:port>                    Open a normal downstream listener on the node
  listen iptables                          Reuse port via iptables mode (node started with --report)
  listen soreuse                           Reuse port via SO_REUSEPORT (node started with --rehost/--report)
  connect <ip:port>                        Connect from this node to a passive child node
  socks <lport|ip:port> [user] [password]  Start a local SOCKS5 listener proxied via this node
  stopsocks                                Stop the local SOCKS5 listener for this node
  forward <lport|ip:port> <target:port>    Forward a local controller port to target via node
  stopforward [0|all|choice|lport]         Stop one (choice/port) or all (0/all) forward services
  backward <rport> <lport>                 Map node port <rport> back to controller port <lport>
  stopbackward [0|all|choice|rport]        Stop one or all backward mappings
  upload <local> <remote>                  Upload local file to node ("quoted paths" supported)
  download <remote> <local>                Download remote node file to controller local path
  sshtunnel <ssh_ip:port> <agent_port> <user> <pass>            Join a node via SSH jump (password auth)
  sshtunnel <ssh_ip:port> <agent_port> 1 <user> <pass>          Same (explicit menu auth method 1)
  sshtunnel <ssh_ip:port> <agent_port> 2 <user> <keyfile>       Join via SSH jump (private key auth)
  sshtunnel <ssh_ip:port> <agent_port> -u <user> [-p pass] [-k keyfile]
  addmemo <text...>                        Set memo for this node
  delmemo                                  Clear memo for this node
  shutdown                                 Terminate remote node process
  back                                     Return to (admin) main panel
  exit / quit                              Confirm (y/n) before exiting undertow-server (or 'exit y')"#;

pub fn tokenize(line: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut token_started = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '\\' {
                if let Some(&next) = chars.peek() {
                    if next == '"' || next == '\\' {
                        cur.push(next);
                        chars.next();
                        continue;
                    }
                }
                cur.push(c);
            } else if c == '"' {
                in_quotes = false;
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
            token_started = true;
        } else if c.is_whitespace() {
            if token_started || !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
                token_started = false;
            }
        } else if c == '\\' {
            if let Some(next) = chars.next() {
                cur.push(next);
                token_started = true;
            } else {
                cur.push('\\');
            }
        } else {
            cur.push(c);
            token_started = true;
        }
    }

    if in_quotes {
        return Err("unclosed double quote in command".to_string());
    }
    if token_started || !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

pub(crate) fn parse_stop_choice(args: &[String]) -> Result<usize, String> {
    match args {
        [] => Err(
            "Usage: stopforward 0 (or all) for all services, or choice index / listen port to stop one"
                .to_string(),
        ),
        [one] if one == "all" => Ok(0),
        [one] => one
            .parse::<usize>()
            .map_err(|_| "choice must be a non-negative integer (0 = all)".to_string()),
        _ => Err("Usage: stopforward [0|all|choice|lport]".to_string()),
    }
}

pub(crate) fn sshtunnel_usage() -> &'static str {
    "Usage: sshtunnel <ssh_ip:port> <agent_port> (<user> <pass> | 1 <user> <pass> | 2 <user> <keyfile> | -u <user> [-p <pass>] [-k <keyfile>])"
}

pub(crate) type ParsedSshAuth = (u16, String, String, Option<String>);

pub(crate) fn parse_sshtunnel_auth(rest: &[String]) -> Result<ParsedSshAuth, ()> {
    let has_flags = rest.iter().any(|t| {
        matches!(
            t.as_str(),
            "-u" | "--user" | "-p" | "--pass" | "-k" | "--key" | "-key"
        )
    });

    if has_flags {
        let mut user = None;
        let mut pass = None;
        let mut key_path = None;
        let mut i = 0;
        while i < rest.len() {
            let val = rest.get(i + 1).ok_or(())?.clone();
            match rest[i].as_str() {
                "-u" | "--user" => user = Some(val),
                "-p" | "--pass" => pass = Some(val),
                "-k" | "--key" | "-key" => key_path = Some(val),
                _ => return Err(()),
            }
            i += 2;
        }
        let user = user.ok_or(())?;
        if let Some(kp) = key_path {
            return Ok((1, user, String::new(), Some(kp)));
        }
        Ok((0, user, pass.ok_or(())?, None))
    } else if rest.len() == 2 {
        Ok((0, rest[0].clone(), rest[1].clone(), None))
    } else if rest.len() == 3 && rest[0] == "1" {
        Ok((0, rest[1].clone(), rest[2].clone(), None))
    } else if rest.len() == 3 && rest[0] == "2" {
        Ok((1, rest[1].clone(), String::new(), Some(rest[2].clone())))
    } else {
        Err(())
    }
}
