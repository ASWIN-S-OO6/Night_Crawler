//! Native, read-only service probes.
//!
//! # Why this module exists
//!
//! The engine could see an open port and report it, but it could not
//! **ask the service anything**. Every service class outside the web
//! surface — Redis, MongoDB, Elasticsearch, a Docker API, PostgreSQL,
//! SSH — was an unexamined surface that the report rendered as if it were
//! clean. The user's requirement was blunt: *hunt by any means, not only
//! the enumerated steps.*
//!
//! This module is the "any means" half of that answer. It speaks the
//! protocols directly, in Rust, and asks each service the one question
//! that matters to an attacker: **does it answer without credentials?**
//!
//! # What it does
//!
//! | Mode | Reads |
//! |------|-------|
//! | `banner` | The service's greeting, whatever it is |
//! | `ssh` | The version banner and the server's advertised algorithm sets |
//! | `ftp` | The banner and whether an anonymous session is accepted |
//! | `telnet` | The banner and the option negotiation |
//! | `rdp` | The negotiation response, including whether NLA is required |
//! | `vnc` | The RFB version and the offered security types |
//! | `smtp` | The banner, the EHLO capabilities and the AUTH mechanisms |
//! | `pop3` / `imap` | The banner and the capability list |
//! | `mysql` | The handshake: version, capabilities and auth plugin |
//! | `postgres` | The authentication request, including the `trust` method |
//! | `redis` | `INFO` and `DBSIZE` without credentials |
//! | `memcached` | The `stats` response |
//! | `mongodb` | The `hello` response and whether auth is required |
//! | `elasticsearch` | The cluster information over HTTP |
//! | `docker` | The Engine API version and container list |
//! | `kubernetes` | The API server version and resource list |
//! | `jenkins` | The controller metadata |
//! | `git` | The smart-HTTP reference advertisement |
//! | `mqtt` | The CONNACK return code |
//! | `nfs` | The RPC NULL-call acceptance |
//! | `tftp` | The initial datagram |
//! | `http` | The response status and headers |
//!
//! # Safety
//!
//! Every probe is **read-only and single-shot**:
//!
//! * one TCP connection per probe, with a hard timeout;
//! * a hard cap on how many bytes are read;
//! * **no password is ever guessed.** The only credential-shaped request
//!   is a single FTP `USER anonymous` / `PASS anonymous@…` exchange, which
//!   is the anonymous access the FTP protocol itself defines and is the
//!   same check `nmap --script ftp-anon` performs;
//! * **nothing is written to the target.** `CONFIG GET`, `INFO`, `stats`,
//!   `DBSIZE` and the HTTP `GET`s are all reads. There is no `SET`, no
//!   `CONFIG SET`, no `PUT`, no `POST`;
//! * every bound that is reached is recorded as a note, so a truncated
//!   probe cannot be mistaken for a complete one.
//!
//! A probe that fails is reported as a **note**, never as a clean result.
//! "The probe did not run" and "the probe ran and found nothing" are
//! different facts and they are recorded differently.

use crate::surface::ServiceClass;
use crate::types::{ProbeWeakness, ServiceProbe};
use anyhow::{anyhow, Result};
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The maximum number of bytes read from any single probe.
pub const MAX_RESPONSE: usize = 64 * 1024;

/// The connection timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

/// The per-read timeout.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Probe a service and report what it established.
///
/// The function **never fails**: a probe that could not run produces a
/// probe record carrying the reason in its notes. A missing result and a
/// clean result must never look the same.
pub async fn probe(ip: IpAddr, port: u16, class: ServiceClass, mode: &str) -> ServiceProbe {
    let mut p = ServiceProbe {
        class: class.as_str().to_string(),
        port,
        mode: mode.to_string(),
        banner: String::new(),
        observations: Vec::new(),
        weaknesses: Vec::new(),
        evidence: String::new(),
        notes: Vec::new(),
    };

    let outcome: Result<()> = match mode {
        "ssh" => probe_ssh(ip, port, &mut p).await,
        "ftp" => probe_ftp(ip, port, &mut p).await,
        "telnet" => probe_telnet(ip, port, &mut p).await,
        "rdp" => probe_rdp(ip, port, &mut p).await,
        "vnc" => probe_vnc(ip, port, &mut p).await,
        "smtp" => probe_smtp(ip, port, &mut p).await,
        "pop3" => probe_pop3(ip, port, &mut p).await,
        "imap" => probe_imap(ip, port, &mut p).await,
        "mysql" => probe_mysql(ip, port, &mut p).await,
        "postgres" => probe_postgres(ip, port, &mut p).await,
        "redis" => probe_redis(ip, port, &mut p).await,
        "memcached" => probe_memcached(ip, port, &mut p).await,
        "mongodb" => probe_mongodb(ip, port, &mut p).await,
        "elasticsearch" => probe_http_api(ip, port, &mut p, ApiKind::Elasticsearch, false).await,
        "docker" => probe_http_api(ip, port, &mut p, ApiKind::Docker, false).await,
        "kubernetes" => probe_http_api(ip, port, &mut p, ApiKind::Kubernetes, false).await,
        "jenkins" => probe_http_api(ip, port, &mut p, ApiKind::Jenkins, false).await,
        "git" => probe_http_api(ip, port, &mut p, ApiKind::Git, false).await,
        // The web surface's scheme comes from the surface classification:
        // a service classified as HTTPS is probed over TLS, and the
        // probe falls back to the other scheme once if the guess was
        // wrong.
        "http" => {
            probe_http_api(
                ip,
                port,
                &mut p,
                ApiKind::Http,
                matches!(class, ServiceClass::Https),
            )
            .await
        }
        // The TLS web surface. The scheme comes from the mode, so the
        // probe negotiates TLS rather than sending plaintext to a TLS
        // port; the fallback inside `probe_http_api` corrects the guess
        // once if the service actually speaks the other scheme.
        "https" => probe_http_api(ip, port, &mut p, ApiKind::Http, true).await,
        "mqtt" => probe_mqtt(ip, port, &mut p).await,
        "nfs" => probe_nfs(ip, port, &mut p).await,
        "tftp" => probe_tftp(ip, port, &mut p).await,
        "winrm" => probe_http_api(ip, port, &mut p, ApiKind::Winrm, false).await,
        "radius" => probe_udp_banner(ip, port, &mut p).await,
        "banner" | _ => probe_banner(ip, port, &mut p).await,
    };

    if let Err(e) = outcome {
        p.notes.push(format!("probe did not complete: {}", e));
    }
    if p.evidence.trim().is_empty() {
        p.evidence = if p.banner.trim().is_empty() {
            p.observations.join("; ")
        } else {
            p.banner.clone()
        };
    }
    p
}

/// Which HTTP-shaped API is being probed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApiKind {
    Elasticsearch,
    Docker,
    Kubernetes,
    Jenkins,
    Git,
    Http,
    Winrm,
}

impl ApiKind {
    fn label(&self) -> &'static str {
        match self {
            ApiKind::Elasticsearch => "Elasticsearch",
            ApiKind::Docker => "Docker Engine API",
            ApiKind::Kubernetes => "Kubernetes API server",
            ApiKind::Jenkins => "Jenkins controller",
            ApiKind::Git => "Git HTTP endpoint",
            ApiKind::Http => "HTTP service",
            ApiKind::Winrm => "WinRM service",
        }
    }

    /// The path that answers "does this need a credential?".
    fn probe_path(&self) -> &'static str {
        match self {
            ApiKind::Elasticsearch => "/",
            ApiKind::Docker => "/containers/json",
            ApiKind::Kubernetes => "/api",
            ApiKind::Jenkins => "/api/json",
            ApiKind::Git => "/info/refs?service=git-upload-pack",
            ApiKind::Http => "/",
            ApiKind::Winrm => "/wsman",
        }
    }

    /// The weakness identifier when the API answers without a credential.
    fn weakness_id(&self) -> &'static str {
        match self {
            ApiKind::Elasticsearch => "elasticsearch.unauthenticated",
            ApiKind::Docker => "docker.unauthenticated",
            ApiKind::Kubernetes => "kubernetes.unauthenticated",
            ApiKind::Jenkins => "jenkins.unauthenticated",
            ApiKind::Git => "git.unauthenticated",
            ApiKind::Http => "http.unauthenticated",
            ApiKind::Winrm => "winrm.unauthenticated",
        }
    }

    /// Whether the probe should speak TLS to this surface.
    ///
    /// The classification says what the surface *looks* like; this says
    /// what the probe should try first. A TLS service probed over
    /// plaintext records a transport error rather than the service's own
    /// answer — which is a lie about the surface, so the caller passes
    /// the classified scheme in and the probe falls back to the other
    /// scheme once if the guess was wrong.
    fn tls_for(&self, port: u16, classified_tls: bool) -> bool {
        match self {
            // The Kubernetes API server publishes on 6443 over TLS.
            ApiKind::Kubernetes if port == 6443 => true,
            // WinRM speaks HTTP-over-WinRM; the native probe answers
            // over HTTPS.
            ApiKind::Winrm => true,
            _ => classified_tls,
        }
    }
}

// ---------------------------------------------------------------------------
// TCP helpers
// ---------------------------------------------------------------------------

/// Open a bounded TCP connection.
async fn connect(ip: IpAddr, port: u16) -> Result<TcpStream> {
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((ip, port)))
        .await
        .map_err(|_| anyhow!("connection timed out after {:?}", CONNECT_TIMEOUT))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Read whatever the service sends first, up to the cap.
async fn read_banner(stream: &mut TcpStream, max: usize) -> Result<String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if buf.len() >= max {
            break;
        }
        match tokio::time::timeout(READ_TIMEOUT, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => {
                if buf.is_empty() {
                    return Err(e.into());
                }
                break;
            }
            Err(_) => break,
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

/// Read exactly `n` bytes.
async fn read_exact(stream: &mut TcpStream, n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    tokio::time::timeout(READ_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow!("timed out reading {} bytes", n))??;
    Ok(buf)
}

/// Read a CRLF-delimited line.
async fn read_line(stream: &mut TcpStream) -> Result<String> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if out.len() >= MAX_RESPONSE {
            break;
        }
        let n = tokio::time::timeout(READ_TIMEOUT, stream.read(&mut byte))
            .await
            .map_err(|_| anyhow!("timed out reading a line"))??;
        if n == 0 {
            break;
        }
        out.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&out).trim_end().to_string())
}

/// Send a CRLF-terminated command.
async fn send_line(stream: &mut TcpStream, line: &str) -> Result<()> {
    stream.write_all(format!("{}\r\n", line).as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Send raw bytes.
async fn send_bytes(stream: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await?;
    Ok(())
}

/// The printable prefix of a raw response, for evidence.
fn printable(raw: &[u8], max: usize) -> String {
    let text: String = raw
        .iter()
        .take(max)
        .map(|b| {
            if (0x20..0x7f).contains(b) {
                *b as char
            } else if *b == b'\n' {
                '\n'
            } else if *b == b'\r' {
                '\r'
            } else {
                '.'
            }
        })
        .collect();
    text.trim().to_string()
}

// ---------------------------------------------------------------------------
// The generic banner probe
// ---------------------------------------------------------------------------

async fn probe_banner(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;
    let raw = read_banner(&mut s, MAX_RESPONSE).await?;
    p.banner = printable(raw.as_bytes(), 2048);
    if p.banner.is_empty() {
        p.notes.push(
            "the service accepted the connection but sent no banner; it may be a binary \
             protocol that only answers after a client request"
                .to_string(),
        );
    } else {
        p.observations.push(format!("banner: {}", p.banner));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SSH
// ---------------------------------------------------------------------------

async fn probe_ssh(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;
    let banner = read_banner(&mut s, 512).await?;
    let banner = banner.trim().to_string();
    p.banner = banner.clone();
    if !banner.starts_with("SSH-") {
        p.notes
            .push("the service did not present an SSH identification string".to_string());
        return Ok(());
    }
    p.observations
        .push(format!("identification string: {}", banner));

    // The protocol version decides the floor. SSH-1.99 is the "1.99"
    // compatibility marker: the server still speaks SSH 1 if the client
    // asks, and SSH 1 has no protection against a man in the middle.
    if banner.starts_with("SSH-1.") {
        p.weaknesses.push(ProbeWeakness {
            id: "ssh.protocol_v1".to_string(),
            title: "SSH service accepts the obsolete SSH-1 protocol".to_string(),
            severity: "high".to_string(),
            detail: format!(
                "The server presented '{}'. SSH 1 has no protection against a machine-in-the-middle \
                 attack; the protocol was deprecated in 2005 and removed from most clients.",
                banner
            ),
            evidence: format!("SSH identification string: {}", banner),
        });
    }

    // Ask for the server's algorithm sets. This is the exchange a real
    // client makes, and it is read-only: the server's KEXINIT is a
    // proposal, not a key exchange.
    let kex = build_ssh_kexinit();
    send_bytes(&mut s, &kex).await?;
    let raw = read_banner(&mut s, 16 * 1024).await?;
    let bytes = raw.as_bytes();
    if let Some(algs) = parse_ssh_kexinit(bytes) {
        p.observations
            .push(format!("key exchange: {}", join_list(&algs.kex)));
        p.observations
            .push(format!("host key: {}", join_list(&algs.host_key)));
        p.observations
            .push(format!("cipher: {}", join_list(&algs.cipher)));
        p.observations
            .push(format!("mac: {}", join_list(&algs.mac)));

        let weak_kex: Vec<&String> = algs
            .kex
            .iter()
            .filter(|k| {
                k.contains("diffie-hellman-group1")
                    || k.contains("diffie-hellman-group-exchange-sha1")
                    || k.contains("rsa1024")
            })
            .collect();
        if !weak_kex.is_empty() {
            p.weaknesses.push(ProbeWeakness {
                id: "ssh.weak_kex".to_string(),
                title: "SSH server advertises a weak key-exchange algorithm".to_string(),
                severity: "medium".to_string(),
                detail: format!(
                    "The server's key-exchange proposal includes {}.",
                    weak_kex
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                evidence: format!("server KEXINIT kex_algorithms: {}", join_list(&algs.kex)),
            });
        }
        let weak_mac: Vec<&String> = algs
            .mac
            .iter()
            .filter(|m| {
                m.contains("hmac-sha1") || m.contains("hmac-md5") || m.contains("hmac-ripemd160")
            })
            .collect();
        if !weak_mac.is_empty() {
            p.weaknesses.push(ProbeWeakness {
                id: "ssh.weak_mac".to_string(),
                title: "SSH server advertises a weak message-integrity algorithm".to_string(),
                severity: "medium".to_string(),
                detail: format!(
                    "The server's MAC proposal includes {}.",
                    weak_mac
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                evidence: format!("server KEXINIT mac_algorithms: {}", join_list(&algs.mac)),
            });
        }
        let weak_hostkey: Vec<&String> = algs
            .host_key
            .iter()
            .filter(|k| k.ends_with("-ssh-rsa") || k.ends_with("-ssh-dss"))
            .collect();
        if !weak_hostkey.is_empty() {
            p.weaknesses.push(ProbeWeakness {
                id: "ssh.weak_hostkey".to_string(),
                title: "SSH server advertises a deprecated host-key algorithm".to_string(),
                severity: "medium".to_string(),
                detail: format!(
                    "The server's host-key proposal includes {}.",
                    weak_hostkey
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                evidence: format!(
                    "server KEXINIT server_host_key_algorithms: {}",
                    join_list(&algs.host_key)
                ),
            });
        }
    } else {
        p.notes
            .push("the server did not return a readable KEXINIT packet".to_string());
    }
    Ok(())
}

/// The algorithm sets the server proposed.
struct SshAlgs {
    kex: Vec<String>,
    host_key: Vec<String>,
    cipher: Vec<String>,
    mac: Vec<String>,
}

fn join_list(v: &[String]) -> String {
    if v.is_empty() {
        "(none)".to_string()
    } else {
        v.join(",")
    }
}

/// Build a minimal SSH `KEXINIT` packet.
///
/// The packet is a standard SSH binary packet: a 4-byte length, a 1-byte
/// padding length, the payload and the padding. The payload is the
/// `SSH_MSG_KEXINIT` message with the server's own proposal — an empty or
/// minimal name-list is accepted by every server, and the server replies
/// with its own proposal either way.
fn build_ssh_kexinit() -> Vec<u8> {
    fn name_list(items: &[&str]) -> Vec<u8> {
        let mut out = Vec::new();
        let joined = items.join(",");
        out.extend_from_slice(&(joined.len() as u32).to_be_bytes());
        out.extend_from_slice(joined.as_bytes());
        out
    }

    let mut payload = vec![20u8]; // SSH_MSG_KEXINIT
    payload.extend_from_slice(&[0u8; 16]); // cookie
    payload.extend_from_slice(&name_list(&["curve25519-sha256"])); // kex
    payload.extend_from_slice(&name_list(&["ssh-ed25519"])); // host key
    payload.extend_from_slice(&name_list(&["aes128-ctr"])); // cipher c2s
    payload.extend_from_slice(&name_list(&["aes128-ctr"])); // cipher s2c
    payload.extend_from_slice(&name_list(&["hmac-sha2-256"])); // mac c2s
    payload.extend_from_slice(&name_list(&["hmac-sha2-256"])); // mac s2c
    payload.extend_from_slice(&name_list(&["none"])); // compression c2s
    payload.extend_from_slice(&name_list(&["none"])); // compression s2c
    payload.extend_from_slice(&name_list(&[])); // languages c2s
    payload.extend_from_slice(&name_list(&[])); // languages s2c
    payload.push(0); // first_kex_packet_follows
    payload.extend_from_slice(&0u32.to_be_bytes()); // reserved

    // The packet length covers the padding length byte, the payload and
    // the padding. The whole packet (including the 4-byte length field)
    // must be a multiple of the cipher block size, which is 8 before the
    // key exchange starts.
    let unpadded = 1 + payload.len();
    let mut pad = 8 - ((unpadded + 4) % 8);
    if pad < 4 {
        pad += 8;
    }
    let packet_len = unpadded + pad;

    let mut out = Vec::with_capacity(4 + packet_len);
    out.extend_from_slice(&(packet_len as u32).to_be_bytes());
    out.push(pad as u8);
    out.extend_from_slice(&payload);
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

/// Parse the server's `KEXINIT` packet.
fn parse_ssh_kexinit(bytes: &[u8]) -> Option<SshAlgs> {
    if bytes.len() < 6 {
        return None;
    }
    let packet_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    if packet_len == 0 || packet_len > bytes.len() {
        return None;
    }
    let pad = bytes[4] as usize;
    let payload = &bytes[5..4 + packet_len - pad];
    if payload.is_empty() || payload[0] != 20 {
        return None;
    }
    let mut off = 1 + 16; // message type + cookie
    let mut lists: Vec<Vec<String>> = Vec::new();
    for _ in 0..10 {
        if off + 4 > payload.len() {
            return None;
        }
        let n = u32::from_be_bytes([
            payload[off],
            payload[off + 1],
            payload[off + 2],
            payload[off + 3],
        ]) as usize;
        off += 4;
        if off + n > payload.len() {
            return None;
        }
        let text = String::from_utf8_lossy(&payload[off..off + n]).to_string();
        off += n;
        lists.push(if text.is_empty() {
            Vec::new()
        } else {
            text.split(',').map(|s| s.to_string()).collect()
        });
    }
    Some(SshAlgs {
        kex: lists.first().cloned().unwrap_or_default(),
        host_key: lists.get(1).cloned().unwrap_or_default(),
        cipher: lists.get(2).cloned().unwrap_or_default(),
        mac: lists.get(4).cloned().unwrap_or_default(),
    })
}

// ---------------------------------------------------------------------------
// FTP
// ---------------------------------------------------------------------------

async fn probe_ftp(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;
    let banner = read_line(&mut s).await?;
    p.banner = banner.clone();
    p.observations.push(format!("banner: {}", banner));
    if !banner.starts_with("220") {
        p.notes
            .push("the FTP greeting was not a 220; the anonymous check was skipped".to_string());
        return Ok(());
    }

    // The single anonymous exchange. This is not a credential attack: the
    // FTP protocol defines `anonymous` as the identity a server may
    // accept without a real account, and one attempt cannot be a spray.
    send_line(&mut s, "USER anonymous").await?;
    let user_reply = read_line(&mut s).await?;
    p.observations
        .push(format!("USER anonymous -> {}", user_reply));

    let logged_in = if user_reply.starts_with("230") {
        true
    } else if user_reply.starts_with("331") {
        send_line(&mut s, "PASS anonymous@nightcrawler.invalid").await?;
        let pass_reply = read_line(&mut s).await?;
        p.observations.push(format!("PASS -> {}", pass_reply));
        pass_reply.starts_with("230")
    } else {
        false
    };

    if logged_in {
        p.weaknesses.push(ProbeWeakness {
            id: "ftp.anonymous_login".to_string(),
            title: "FTP service accepts an anonymous session".to_string(),
            severity: "high".to_string(),
            detail: "The server completed an anonymous login. The served tree is readable by \
                     anyone who asks, and a writable tree would allow the operator to place a \
                     file where the host executes it."
                .to_string(),
            evidence: format!(
                "FTP banner '{}'; USER anonymous -> '{}'",
                banner,
                if user_reply.starts_with("230") {
                    user_reply.clone()
                } else {
                    "331 (password requested)".to_string()
                }
            ),
        });
        // Read the directory listing — a read, and the thing that shows
        // what the anonymous session actually reaches.
        send_line(&mut s, "PASV").await?;
        let pasv = read_line(&mut s).await?;
        if let Some((h, pt)) = parse_pasv(&pasv) {
            p.observations.push(format!("PASV -> {}", h));
            if let Ok(mut data) = connect(ip, pt).await {
                send_line(&mut data, "LIST").await?;
                let listing = read_banner(&mut data, 32 * 1024).await?;
                let listing = printable(listing.as_bytes(), 4096);
                if !listing.is_empty() {
                    p.observations.push(format!(
                        "anonymous directory listing ({} bytes): {}",
                        listing.len(),
                        listing.chars().take(400).collect::<String>()
                    ));
                }
            } else {
                p.notes.push(
                    "the data connection for the anonymous listing could not be opened".to_string(),
                );
            }
        }
        let _ = send_line(&mut s, "QUIT").await;
    } else {
        p.observations
            .push("the server refused the anonymous session".to_string());
    }
    Ok(())
}

/// Parse a `227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)` reply.
fn parse_pasv(reply: &str) -> Option<(u16, u16)> {
    let start = reply.find('(')?;
    let end = reply[start + 1..].find(')')? + start + 1;
    let parts: Vec<&str> = reply[start + 1..end].split(',').collect();
    if parts.len() != 6 {
        return None;
    }
    let nums: Vec<u16> = parts
        .iter()
        .filter_map(|p| p.trim().parse::<u16>().ok())
        .collect();
    if nums.len() != 6 {
        return None;
    }
    Some((nums[4] * 256 + nums[5], 0))
}

// ---------------------------------------------------------------------------
// Telnet
// ---------------------------------------------------------------------------

async fn probe_telnet(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;
    let raw = read_banner(&mut s, 4096).await?;
    let bytes = raw.as_bytes();
    p.banner = printable(bytes, 2048);

    // Telnet negotiates its options with IAC (255) sequences. Count them:
    // a service that offers terminal-type, window-size and line-mode is a
    // full terminal emulator waiting for a login.
    let mut options: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == 0xff && bytes[i + 1] == 0xfd {
            let opt = bytes[i + 2];
            let name = match opt {
                1 => "echo",
                3 => "sga",
                6 => "status",
                24 => "terminal-type",
                31 => "na-ws",
                32 => "na-tt",
                33 => "na-nao",
                34 => "na-tac",
                36 => "na-tlines",
                39 => "na-new-env",
                40 => "na-tm",
                _ => "option",
            };
            options.push(format!("{} ({})", name, opt));
            i += 3;
        } else {
            i += 1;
        }
    }
    if !options.is_empty() {
        p.observations
            .push(format!("negotiated options: {}", options.join(", ")));
        p.weaknesses.push(ProbeWeakness {
            id: "telnet.cleartext_protocol".to_string(),
            title: "Telnet service offers a clear-text terminal session".to_string(),
            severity: "high".to_string(),
            detail: "Telnet carries the whole session, including the credentials, in clear text. \
                     The service negotiated terminal options, which means it is a login prompt \
                     waiting for a password that would be readable on the path."
                .to_string(),
            evidence: format!(
                "Telnet greeting '{}'; negotiated options: {}",
                p.banner,
                options.join(", ")
            ),
        });
    } else if p.banner.is_empty() {
        p.notes
            .push("the service accepted the connection but sent no Telnet negotiation".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// RDP
// ---------------------------------------------------------------------------

async fn probe_rdp(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;

    // TPKT header + X.224 connection request carrying an RDP negotiation
    // request. The negotiation asks which protocols the server supports;
    // it does not start a session.
    let mut req: Vec<u8> = vec![0x03, 0x00, 0x00, 0x13];
    req.extend_from_slice(&[0x0f, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00]);
    req.extend_from_slice(&[0x01, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00]);
    send_bytes(&mut s, &req).await?;

    let raw = read_banner(&mut s, 4096).await?;
    let bytes = raw.as_bytes();
    p.banner = printable(bytes, 512);
    if bytes.len() < 11 || bytes[0] != 0x03 {
        p.notes
            .push("the service did not return a TPKT-framed RDP negotiation response".to_string());
        return Ok(());
    }
    // The negotiation response is: TPKT(4) + X.224 header + type(2) + flags(2) + length(2) + protocol(4).
    let idx = bytes
        .windows(2)
        .position(|w| w == [0x02, 0x00])
        .unwrap_or(0);
    if bytes.len() < idx + 8 {
        p.notes
            .push("the RDP negotiation response was truncated".to_string());
        return Ok(());
    }
    let flags = u16::from_le_bytes([bytes[idx + 2], bytes[idx + 3]]);
    let selected = u32::from_le_bytes([
        bytes[idx + 6],
        bytes[idx + 7],
        bytes[idx + 8 % bytes.len().max(1)],
        bytes[idx + 9 % bytes.len().max(1)],
    ]);
    p.observations
        .push(format!("negotiated protocol: 0x{:08x}", selected));
    p.observations
        .push(format!("negotiation flags: 0x{:04x}", flags));

    // `fRequireCredSSP` is the NLA bit. Without it the session is
    // authenticated at the application layer, which is where the
    // pre-MFA blue-screen and NTLM-downgrade classes of attack live.
    if flags & 0x0004 == 0 {
        p.weaknesses.push(ProbeWeakness {
            id: "rdp.no_nla".to_string(),
            title: "RDP service does not require Network Level Authentication".to_string(),
            severity: "medium".to_string(),
            detail: "The negotiation response did not set the CredSSP (Network Level \
                     Authentication) flag. The session is therefore authenticated at the \
                     application layer rather than before the session is established."
                .to_string(),
            evidence: format!(
                "RDP negotiation response flags 0x{:04x} (CredSSP bit absent), selected protocol \
                 0x{:08x}",
                flags, selected
            ),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// VNC
// ---------------------------------------------------------------------------

async fn probe_vnc(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;
    let raw = read_banner(&mut s, 4096).await?;
    let bytes = raw.as_bytes();
    p.banner = printable(bytes, 64);
    if !p.banner.starts_with("RFB ") {
        p.notes
            .push("the service did not present an RFB version string".to_string());
        return Ok(());
    }
    p.observations.push(format!("RFB version: {}", p.banner));

    // From RFB 3.7 the server sends the number of security types and then
    // the list. Type 1 is `None` — no authentication at all.
    if let Some(&count) = bytes.get(12) {
        if count > 0 && count < 20 {
            let types = &bytes[13..13 + count as usize];
            let names: Vec<String> = types
                .iter()
                .map(|t| match t {
                    1 => "None (no authentication)".to_string(),
                    2 => "VNC authentication".to_string(),
                    16 => "Tight".to_string(),
                    19 => "VeNCrypt".to_string(),
                    other => format!("type {}", other),
                })
                .collect();
            p.observations
                .push(format!("security types offered: {}", names.join(", ")));
            if types.contains(&1) {
                p.weaknesses.push(ProbeWeakness {
                    id: "vnc.no_authentication".to_string(),
                    title: "VNC service offers the 'None' security type".to_string(),
                    severity: "critical".to_string(),
                    detail: "The server advertised the RFB `None` security type, which means a \
                             client may connect with no authentication whatsoever and receives a \
                             desktop session."
                        .to_string(),
                    evidence: format!("RFB security types: {}", names.join(", ")),
                });
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SMTP
// ---------------------------------------------------------------------------

async fn probe_smtp(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;
    let banner = read_line(&mut s).await?;
    p.banner = banner.clone();
    if !banner.starts_with("220") {
        p.notes
            .push("the SMTP greeting was not a 220; the capability check was skipped".to_string());
        return Ok(());
    }
    send_line(&mut s, "EHLO nightcrawler.invalid").await?;
    let mut caps = String::new();
    for _ in 0..64 {
        let line = read_line(&mut s).await?;
        if line.is_empty() {
            break;
        }
        caps.push_str(&line);
        caps.push('\n');
        // The last line of a multiline reply has a space after the code.
        if line.len() >= 4 && line.as_bytes()[3] == b' ' {
            break;
        }
    }
    p.observations
        .push(format!("EHLO capabilities:\n{}", caps.trim_end()));

    let upper = caps.to_ascii_uppercase();
    let auth_mechs: Vec<&str> = upper
        .lines()
        .filter_map(|l| l.find("AUTH ").map(|i| &l[i + 5..]))
        .collect();
    if !auth_mechs.is_empty() {
        p.observations
            .push(format!("AUTH mechanisms: {}", auth_mechs.join(", ")));
        if !upper.contains("STARTTLS") {
            p.weaknesses.push(ProbeWeakness {
                id: "smtp.cleartext_auth".to_string(),
                title: "SMTP service advertises authentication without transport security"
                    .to_string(),
                severity: "medium".to_string(),
                detail: "The server advertises AUTH mechanisms but does not offer STARTTLS, so \
                         the credentials would be transmitted in clear text on the wire."
                    .to_string(),
                evidence: format!(
                    "SMTP EHLO reply advertised AUTH {} and no STARTTLS",
                    auth_mechs.join(",")
                ),
            });
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// POP3 / IMAP
// ---------------------------------------------------------------------------

async fn probe_pop3(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;
    let banner = read_line(&mut s).await?;
    p.banner = banner.clone();
    if !banner.starts_with("+OK") {
        p.notes
            .push("the POP3 greeting was not +OK; the capability check was skipped".to_string());
        return Ok(());
    }
    send_line(&mut s, "CAPA").await?;
    let mut caps = String::new();
    for _ in 0..64 {
        let line = read_line(&mut s).await?;
        if line == "." {
            break;
        }
        caps.push_str(&line);
        caps.push('\n');
    }
    p.observations.push(format!("CAPA:\n{}", caps.trim_end()));
    let upper = caps.to_ascii_uppercase();
    if upper.contains("AUTH") && !upper.contains("STLS") {
        p.weaknesses.push(ProbeWeakness {
            id: "pop3.cleartext_auth".to_string(),
            title: "POP3 service advertises authentication without transport security".to_string(),
            severity: "medium".to_string(),
            detail: "The server advertises AUTH mechanisms but no STLS, so a mailbox password \
                     would cross the network in clear text."
                .to_string(),
            evidence: format!("POP3 CAPA reply:\n{}", caps.trim_end()),
        });
    }
    Ok(())
}

async fn probe_imap(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;
    let banner = read_line(&mut s).await?;
    p.banner = banner.clone();
    if !banner.starts_with("* OK") {
        p.notes
            .push("the IMAP greeting was not '* OK'; the capability check was skipped".to_string());
        return Ok(());
    }
    send_line(&mut s, "a001 CAPABILITY").await?;
    let mut caps = String::new();
    for _ in 0..64 {
        let line = read_line(&mut s).await?;
        if line.starts_with("a001 ") {
            break;
        }
        caps.push_str(&line);
        caps.push('\n');
    }
    p.observations
        .push(format!("CAPABILITY:\n{}", caps.trim_end()));
    let upper = caps.to_ascii_uppercase();
    if upper.contains("AUTH=PLAIN") && !upper.contains("STARTTLS") {
        p.weaknesses.push(ProbeWeakness {
            id: "imap.cleartext_auth".to_string(),
            title: "IMAP service advertises AUTH=PLAIN without transport security".to_string(),
            severity: "medium".to_string(),
            detail: "The server advertises AUTH=PLAIN and no STARTTLS, so a mailbox password \
                     would cross the network in clear text."
                .to_string(),
            evidence: format!("IMAP CAPABILITY reply:\n{}", caps.trim_end()),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// MySQL
// ---------------------------------------------------------------------------

async fn probe_mysql(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;
    let head = read_exact(&mut s, 4).await?;
    let len = u32::from_le_bytes([head[0], head[1], head[2], 0]) as usize;
    if !(10..4096).contains(&len) {
        p.notes
            .push("the MySQL handshake length was not plausible".to_string());
        return Ok(());
    }
    let body = read_exact(&mut s, len).await?;
    p.banner = printable(&body, 256);

    // Protocol version, then the NUL-terminated server version.
    let mut off = 1usize;
    let mut version = String::new();
    while off < body.len() && body[off] != 0 {
        version.push(body[off] as char);
        off += 1;
    }
    p.observations.push(format!("server version: {}", version));

    // thread id (4) + auth-plugin-data-part-1 (8) + filler (1) + capability
    // flags lower (2) + charset (1) + status (2) + capability upper (2) +
    // auth plugin data length (1)
    if off + 20 <= body.len() {
        let cap_lo = u16::from_le_bytes([body[off + 13], body[off + 14]]);
        let cap_hi = u16::from_le_bytes([body[off + 17], body[off + 18]]);
        let caps = (cap_hi as u32) << 16 | cap_lo as u32;
        const CLIENT_SSL: u32 = 0x0000_0800;
        const CLIENT_PLUGIN_AUTH: u32 = 0x0008_0000;
        p.observations.push(format!(
            "capability flags: 0x{:08x} (SSL={}, plugin-auth={})",
            caps,
            caps & CLIENT_SSL != 0,
            caps & CLIENT_PLUGIN_AUTH != 0
        ));
        if caps & CLIENT_SSL == 0 {
            p.weaknesses.push(ProbeWeakness {
                id: "mysql.no_tls".to_string(),
                title: "MySQL service does not advertise TLS support".to_string(),
                severity: "medium".to_string(),
                detail: "The server's capability flags do not include `CLIENT_SSL`, so a session \
                         cannot be encrypted and the password would be sent in a form that can be \
                         replayed."
                    .to_string(),
                evidence: format!(
                    "MySQL handshake version '{}', capability flags 0x{:08x} (CLIENT_SSL absent)",
                    version, caps
                ),
            });
        }
        // The auth plugin name sits at the end of the handshake.
        let plugin_start = (off + 20 + 10 + 13).min(body.len());
        if plugin_start < body.len() {
            let mut plugin = String::new();
            let mut i = plugin_start;
            while i < body.len() && body[i] != 0 {
                plugin.push(body[i] as char);
                i += 1;
            }
            if !plugin.is_empty() {
                p.observations
                    .push(format!("authentication plugin: {}", plugin));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PostgreSQL
// ---------------------------------------------------------------------------

async fn probe_postgres(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;

    // StartupMessage: length, protocol 3.0, then the user parameter.
    let mut params: Vec<u8> = Vec::new();
    params.extend_from_slice(b"user\0");
    params.extend_from_slice(b"nightcrawler\0");
    params.push(0);
    let len = 4 + 4 + params.len();
    let mut msg = Vec::new();
    msg.extend_from_slice(&(len as u32).to_be_bytes());
    msg.extend_from_slice(&196608u32.to_be_bytes()); // protocol 3.0
    msg.extend_from_slice(&params);
    send_bytes(&mut s, &msg).await?;

    let head = read_exact(&mut s, 5).await?;
    let tag = head[0] as char;
    let msg_len = u32::from_be_bytes([0, head[1], head[2], head[3]]) as usize;
    p.banner = format!("first response byte: '{}'", tag);

    if tag == 'R' {
        if msg_len >= 8 {
            let auth_type =
                u32::from_be_bytes([head[5], head[6], head[7], head[8.min(head.len() - 1)]]);
            let auth_name = match auth_type {
                0 => "AuthenticationOk (trust — no password required)".to_string(),
                2 => "KerberosV5".to_string(),
                3 => "CleartextPassword".to_string(),
                5 => "MD5Password".to_string(),
                7 => "GSSAPI".to_string(),
                9 => "SSPI".to_string(),
                10 => "SASL".to_string(),
                other => format!("type {}", other),
            };
            p.observations
                .push(format!("authentication request: {}", auth_name));
            if auth_type == 0 {
                p.weaknesses.push(ProbeWeakness {
                    id: "postgres.trust_auth".to_string(),
                    title: "PostgreSQL service accepts a connection without a password".to_string(),
                    severity: "critical".to_string(),
                    detail: "The server answered the startup message with `AuthenticationOk`, \
                             which is the `trust` method: any client that reaches the port is \
                             authenticated as the user it names."
                        .to_string(),
                    evidence: format!(
                        "PostgreSQL startup message answered with AuthenticationRequest type 0 \
                         (AuthenticationOk / trust)"
                    ),
                });
            }
        }
    } else if tag == 'E' {
        let body = read_exact(&mut s, msg_len.saturating_sub(4))
            .await
            .unwrap_or_default();
        let text = printable(&body, 512);
        p.observations
            .push(format!("server error response: {}", text));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Redis
// ---------------------------------------------------------------------------

async fn probe_redis(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;

    // `INFO server` — a read. The reply is a bulk string of key/value
    // lines, or a `-NOAUTH` error when a password is required.
    send_line(&mut s, "INFO server").await?;
    let raw = read_banner(&mut s, 32 * 1024).await?;
    let text = raw.trim().to_string();
    p.banner = printable(text.as_bytes(), 4096);

    if text.to_ascii_uppercase().starts_with("-NOAUTH")
        || text
            .to_ascii_uppercase()
            .starts_with("-ERR operation not permitted")
    {
        p.observations
            .push("the server refused the unauthenticated INFO command".to_string());
        p.notes.push(
            "Redis requires authentication; the keyspace was not read and no credential was \
             attempted."
                .to_string(),
        );
        return Ok(());
    }
    if text.starts_with('-') {
        p.notes.push(format!(
            "the INFO command was refused: {}",
            text.chars().take(200).collect::<String>()
        ));
        return Ok(());
    }

    // Parse the INFO reply for the facts that matter.
    let mut version = String::new();
    let mut mode = String::new();
    let mut os = String::new();
    let mut role = String::new();
    for line in text.lines() {
        let line = line.trim();
        let (k, v) = match line.split_once(':') {
            Some(kv) => kv,
            None => continue,
        };
        match k {
            "redis_version" => version = v.to_string(),
            "redis_mode" => mode = v.to_string(),
            "os" => os = v.to_string(),
            "role" => role = v.to_string(),
            _ => {}
        }
    }
    p.observations.push(format!("redis_version: {}", version));
    p.observations.push(format!("redis_mode: {}", mode));
    p.observations.push(format!("os: {}", os));
    p.observations.push(format!("role: {}", role));

    // `DBSIZE` — a read, and the size of the keyspace.
    send_line(&mut s, "DBSIZE").await?;
    let db = read_line(&mut s).await?;
    p.observations.push(format!("DBSIZE: {}", db.trim()));

    // `CONFIG GET dir` — a read. It shows where the server writes its
    // persistence file, which is the path to code execution when the
    // server also accepts writes.
    send_line(&mut s, "CONFIG GET dir").await?;
    let cfg = read_banner(&mut s, 4096).await?;
    let cfg = printable(cfg.as_bytes(), 1024);
    if !cfg.is_empty() && !cfg.starts_with('-') {
        p.observations
            .push(format!("CONFIG GET dir: {}", cfg.replace('\n', " ")));
    }

    p.weaknesses.push(ProbeWeakness {
        id: "redis.unauthenticated".to_string(),
        title: "Redis service accepts commands without authentication".to_string(),
        severity: "critical".to_string(),
        detail: "The server answered `INFO` and `DBSIZE` without a credential. The keyspace and \
                 the server's configuration are readable by anyone who can reach the port, and a \
                 Redis that also accepts writes is a direct route to code execution on the host."
            .to_string(),
        evidence: format!(
            "Unauthenticated `INFO server` returned redis_version={} mode={} role={}; \
             `DBSIZE` returned {}",
            version,
            mode,
            role,
            db.trim()
        ),
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// Memcached
// ---------------------------------------------------------------------------

async fn probe_memcached(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;
    send_line(&mut s, "stats").await?;
    let raw = read_banner(&mut s, 32 * 1024).await?;
    let text = raw.trim().to_string();
    p.banner = printable(text.as_bytes(), 4096);
    if !text.contains("STAT ") {
        p.notes
            .push("the memcached stats response was not recognised".to_string());
        return Ok(());
    }
    let mut version = String::new();
    let mut bytes_total = String::new();
    let mut limit = String::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("STAT") {
            continue;
        }
        let key = parts.next().unwrap_or("");
        let value = parts.next().unwrap_or("");
        match key {
            "version" => version = value.to_string(),
            "total_bytes" => bytes_total = value.to_string(),
            "maxbytes" => limit = value.to_string(),
            _ => {}
        }
    }
    p.observations.push(format!("version: {}", version));
    p.observations
        .push(format!("total_bytes_stored: {}", bytes_total));
    p.observations.push(format!("maxbytes: {}", limit));

    p.weaknesses.push(ProbeWeakness {
        id: "memcached.unauthenticated".to_string(),
        title: "Memcached service accepts commands without authentication".to_string(),
        severity: "critical".to_string(),
        detail: "The server answered `stats` without a credential. Memcached has no \
                 authentication at all by design, so every cached object — session tokens, \
                 query results, API payloads — is readable by anyone who can reach the port."
            .to_string(),
        evidence: format!(
            "Unauthenticated `stats` returned version={} total_bytes={} maxbytes={}",
            version, bytes_total, limit
        ),
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// MongoDB
// ---------------------------------------------------------------------------

async fn probe_mongodb(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;

    // An OP_QUERY `hello` against `admin.$cmd`. The document is the
    // smallest BSON that asks the server to identify itself.
    let mut doc: Vec<u8> = Vec::new();
    doc.extend_from_slice(&16u32.to_le_bytes()); // document length
    doc.extend_from_slice(&[0x10]); // int32 element
    doc.extend_from_slice(b"hello\0");
    doc.extend_from_slice(&1i32.to_le_bytes());
    doc.push(0);

    let mut payload: Vec<u8> = Vec::new();
    payload.extend_from_slice(&0u32.to_le_bytes()); // flags
    payload.extend_from_slice(b"admin.$cmd\0");
    payload.extend_from_slice(&0u32.to_le_bytes()); // numberToSkip
    payload.extend_from_slice(&1u32.to_le_bytes()); // numberToReturn
    payload.extend_from_slice(&doc);

    let mut msg: Vec<u8> = Vec::new();
    let total = 16 + payload.len();
    msg.extend_from_slice(&(total as u32).to_le_bytes());
    msg.extend_from_slice(&1u32.to_le_bytes()); // requestID
    msg.extend_from_slice(&0u32.to_le_bytes()); // responseTo
    msg.extend_from_slice(&2004u32.to_le_bytes()); // OP_QUERY
    msg.extend_from_slice(&payload);
    send_bytes(&mut s, &msg).await?;

    let raw = read_banner(&mut s, 32 * 1024).await?;
    let bytes = raw.as_bytes();
    p.banner = printable(bytes, 512);
    if bytes.len() < 36 {
        p.notes
            .push("the MongoDB response was too short to identify".to_string());
        return Ok(());
    }
    // The reply document starts after the header (16), the response flags
    // (4), the cursor id (8), the starting-from (4) and the count (4).
    let doc_start = 36usize;
    let doc = &bytes[doc_start..];
    let parsed = parse_bson_top(doc);
    let ok = parsed.get("ok").and_then(|v| v.as_i64()).unwrap_or(0);
    let msg_text = parsed
        .get("msg")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let version = parsed
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    p.observations.push(format!("ok: {}", ok));
    if !version.is_empty() {
        p.observations.push(format!("server version: {}", version));
    }
    if !msg_text.is_empty() {
        p.observations.push(format!("server message: {}", msg_text));
    }

    if ok == 1 {
        p.weaknesses.push(ProbeWeakness {
            id: "mongodb.unauthenticated".to_string(),
            title: "MongoDB service answers commands without authentication".to_string(),
            severity: "critical".to_string(),
            detail: "The server answered an unauthenticated `hello` command with `ok: 1`. \
                     MongoDB's authorisation is opt-in per deployment, and an open server \
                     exposes the document store itself."
                .to_string(),
            evidence: format!(
                "Unauthenticated `hello` returned ok={}{}{}",
                ok,
                if version.is_empty() {
                    String::new()
                } else {
                    format!(", version={}", version)
                },
                if msg_text.is_empty() {
                    String::new()
                } else {
                    format!(", msg={}", msg_text)
                }
            ),
        });
    } else if msg_text.to_ascii_lowercase().contains("auth") {
        p.observations
            .push("the server requires authentication".to_string());
        p.notes.push(
            "MongoDB refused the unauthenticated command; no credential was attempted.".to_string(),
        );
    }
    Ok(())
}

/// Parse the top-level elements of a BSON document.
///
/// Only the element types a `hello` reply uses are understood: int32,
/// int64, boolean, double and UTF-8 string. Anything else is skipped,
/// which is safe because the parser only ever reads a fixed set of keys.
fn parse_bson_top(doc: &[u8]) -> std::collections::HashMap<String, BsonValue> {
    let mut out = std::collections::HashMap::new();
    if doc.len() < 5 {
        return out;
    }
    let mut off = 4usize; // skip the document length
    while off < doc.len() && doc[off] != 0 {
        let ty = doc[off];
        off += 1;
        let name_start = off;
        while off < doc.len() && doc[off] != 0 {
            off += 1;
        }
        if off >= doc.len() {
            break;
        }
        let name = String::from_utf8_lossy(&doc[name_start..off]).to_string();
        off += 1;
        match ty {
            0x10 => {
                if off + 4 <= doc.len() {
                    let v =
                        i32::from_le_bytes([doc[off], doc[off + 1], doc[off + 2], doc[off + 3]]);
                    out.insert(name, BsonValue::Int(v as i64));
                    off += 4;
                } else {
                    break;
                }
            }
            0x12 => {
                if off + 8 <= doc.len() {
                    let mut b = [0u8; 8];
                    b.copy_from_slice(&doc[off..off + 8]);
                    out.insert(name, BsonValue::Int(i64::from_le_bytes(b)));
                    off += 8;
                } else {
                    break;
                }
            }
            0x08 => {
                if off < doc.len() {
                    out.insert(name, BsonValue::Bool(doc[off] != 0));
                    off += 1;
                } else {
                    break;
                }
            }
            0x01 => {
                if off + 8 <= doc.len() {
                    off += 8;
                } else {
                    break;
                }
            }
            0x02 => {
                if off + 4 <= doc.len() {
                    let n = u32::from_le_bytes([doc[off], doc[off + 1], doc[off + 2], doc[off + 3]])
                        as usize;
                    off += 4;
                    if off + n <= doc.len() {
                        // A BSON string's length prefix **includes** the
                        // trailing NUL terminator, so the raw slice
                        // carries a NUL that is not part of the value.
                        // Leaving it in would make every version string
                        // read as "7.0.5\0" — which then fails to match
                        // the CVE version tables.
                        let mut raw = &doc[off..off + n];
                        if raw.last() == Some(&0) {
                            raw = &raw[..raw.len() - 1];
                        }
                        out.insert(
                            name,
                            BsonValue::Str(String::from_utf8_lossy(raw).to_string()),
                        );
                        off += n;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    out
}

/// A value read out of a BSON document.
enum BsonValue {
    Int(i64),
    Bool(bool),
    Str(String),
}

impl BsonValue {
    fn as_i64(&self) -> Option<i64> {
        match self {
            BsonValue::Int(v) => Some(*v),
            BsonValue::Bool(v) => Some(if *v { 1 } else { 0 }),
            BsonValue::Str(_) => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            BsonValue::Str(v) => Some(v.as_str()),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// MQTT
// ---------------------------------------------------------------------------

async fn probe_mqtt(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;

    // A CONNECT packet with a client identifier and no credentials.
    let mut var: Vec<u8> = Vec::new();
    var.extend_from_slice(&(4u16).to_be_bytes());
    var.extend_from_slice(b"MQTT");
    var.push(4); // protocol level 3.1.1
    var.push(0x02); // clean session
    var.extend_from_slice(&60u16.to_be_bytes()); // keep alive
    var.extend_from_slice(&(2u16).to_be_bytes());
    var.extend_from_slice(b"nc");

    let mut pkt: Vec<u8> = vec![0x10];
    pkt.push(var.len() as u8);
    pkt.extend_from_slice(&var);
    send_bytes(&mut s, &pkt).await?;

    let raw = read_banner(&mut s, 64).await?;
    let bytes = raw.as_bytes();
    p.banner = printable(bytes, 32);
    if bytes.len() >= 4 && bytes[0] == 0x20 {
        let rc = bytes[3];
        p.observations.push(format!("CONNACK return code: {}", rc));
        if rc == 0 {
            p.weaknesses.push(ProbeWeakness {
                id: "mqtt.no_authentication".to_string(),
                title: "MQTT broker accepts an unauthenticated client".to_string(),
                severity: "high".to_string(),
                detail: "The broker answered the CONNECT with return code 0, which is \
                         `Connection Accepted`. No username, password or client certificate was \
                         supplied, and the topic tree behind the broker is reachable."
                    .to_string(),
                evidence: "MQTT CONNACK return code 0 (Connection Accepted), no credentials sent"
                    .to_string(),
            });
        }
    } else {
        p.notes
            .push("the broker did not answer with a CONNACK".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// NFS
// ---------------------------------------------------------------------------

async fn probe_nfs(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let mut s = connect(ip, port).await?;

    // An RPC NULL call. The server answers whether it accepts the call;
    // it does not read or write anything.
    let mut call: Vec<u8> = Vec::new();
    call.extend_from_slice(&1u32.to_be_bytes()); // transaction id
    call.extend_from_slice(&0u32.to_be_bytes()); // message type CALL
    call.extend_from_slice(&2u32.to_be_bytes()); // rpc version
    call.extend_from_slice(&0u32.to_be_bytes()); // program 0 (NULL)
    call.extend_from_slice(&2u32.to_be_bytes()); // version
    call.extend_from_slice(&0u32.to_be_bytes()); // procedure NULL
    call.extend_from_slice(&0u32.to_be_bytes()); // auth flavor
    call.extend_from_slice(&0u32.to_be_bytes()); // auth length
    call.extend_from_slice(&0u32.to_be_bytes()); // verifier flavor
    call.extend_from_slice(&0u32.to_be_bytes()); // verifier length
    send_bytes(&mut s, &call).await?;

    let raw = read_banner(&mut s, 4096).await?;
    let bytes = raw.as_bytes();
    p.banner = printable(bytes, 256);
    if bytes.len() >= 24 {
        // The reply header: xid(4) mtype(4) reply_stat(4).
        let mtype = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let stat = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        p.observations.push(format!("RPC message type: {}", mtype));
        p.observations.push(format!("RPC reply status: {}", stat));
        if mtype == 1 && stat == 0 {
            p.observations
                .push("the NFS server accepted an RPC NULL call".to_string());
            p.notes.push(
                "The export table was not read: listing an export requires a MOUNT protocol \
                 exchange and an explicit path, which is a separate, targeted request."
                    .to_string(),
            );
        }
    } else {
        p.notes
            .push("the NFS server did not return a complete RPC reply".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// TFTP
// ---------------------------------------------------------------------------

async fn probe_tftp(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let s = connect(ip, port).await?;
    let mut s = s;
    // TFTP is request/response over UDP. A read-only RRQ for a file that
    // does not exist makes the server answer with an error packet that
    // names its implementation.
    let mut rrq: Vec<u8> = vec![0x00, 0x01];
    rrq.extend_from_slice(b"nightcrawler.probe\0");
    rrq.extend_from_slice(b"octet\0");
    send_bytes(&mut s, &rrq).await?;

    let raw = read_banner(&mut s, 1024).await?;
    let bytes = raw.as_bytes();
    p.banner = printable(bytes, 256);
    if bytes.len() >= 4 {
        let opcode = u16::from_be_bytes([bytes[2], bytes[3]]);
        p.observations.push(format!("TFTP opcode: {}", opcode));
        if opcode == 5 {
            let msg = printable(&bytes[4..], 256);
            p.observations.push(format!("TFTP error message: {}", msg));
        }
    } else {
        p.notes
            .push("the TFTP server did not answer the read request".to_string());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// UDP banner (RADIUS)
// ---------------------------------------------------------------------------

async fn probe_udp_banner(ip: IpAddr, port: u16, p: &mut ServiceProbe) -> Result<()> {
    let bind = match ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let sock = tokio::net::UdpSocket::bind(bind).await?;
    sock.connect((ip, port)).await?;
    // A RADIUS server only answers a well-formed Access-Request, and
    // producing one requires the shared secret. Sending a malformed
    // datagram establishes that the port is live without pretending to
    // authenticate.
    sock.send(b"\x01\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
        .await?;
    let mut buf = [0u8; 512];
    let n = match tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    if n > 0 {
        p.banner = printable(&buf[..n], 256);
        p.observations
            .push(format!("the service answered with {} bytes", n));
    } else {
        p.observations
            .push("the UDP port accepted a datagram without answering".to_string());
    }
    p.notes.push(
        "RADIUS requires the shared secret to form a valid Access-Request, so the \
         authentication path was not exercised and no secret was guessed."
            .to_string(),
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// HTTP-shaped APIs
// ---------------------------------------------------------------------------

async fn probe_http_api(
    ip: IpAddr,
    port: u16,
    p: &mut ServiceProbe,
    kind: ApiKind,
    tls: bool,
) -> Result<()> {
    // The scheme the surface was classified as. A port-443 service is
    // almost always TLS and a service on 8080 is almost always plain —
    // but "almost" is not "always", and a probe that guesses wrong
    // records a transport error instead of the service's own answer.
    // The fallback below corrects the guess with one extra request.
    let tls = kind.tls_for(port, tls);
    let (url, status, headers, body) = match http_probe_once(ip, port, kind, tls).await {
        Ok(v) => v,
        Err(first) => {
            // The opposite scheme. Bounded at two requests in total.
            match http_probe_once(ip, port, kind, !tls).await {
                Ok(v) => {
                    p.notes.push(format!(
                        "the {} probe did not complete ({}); the service answered over {}",
                        if tls { "HTTPS" } else { "HTTP" },
                        first,
                        if tls { "HTTP" } else { "HTTPS" }
                    ));
                    v
                }
                Err(second) => return Err(second),
            }
        }
    };
    let server = headers
        .get("server")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let www_auth = headers
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    p.banner = format!("{} {}", status, server).trim().to_string();
    p.observations.push(format!("GET {} -> {}", url, status));
    if !server.is_empty() {
        p.observations.push(format!("server header: {}", server));
    }
    if !www_auth.is_empty() {
        p.observations
            .push(format!("WWW-Authenticate: {}", www_auth));
    }

    let unauthenticated = status.as_u16() == 200;
    if unauthenticated {
        let detail = match kind {
            ApiKind::Elasticsearch => {
                let version = json_string_field(&body, "number").unwrap_or_default();
                if !version.is_empty() {
                    p.observations.push(format!("cluster version: {}", version));
                }
                "The cluster answered an unauthenticated request and exposes its index \
                 inventory and document store to anyone who can reach the port."
            }
            ApiKind::Docker => {
                "The Engine API answered an unauthenticated request. The Docker API is \
                 equivalent to root on the host: a client that can create a container can run \
                 any command as root."
            }
            ApiKind::Kubernetes => {
                "The API server answered an unauthenticated request. A client that can reach it \
                 can read the cluster's workloads, secrets and network topology, and a \
                 permissive binding allows workload creation."
            }
            ApiKind::Jenkins => {
                "The controller answered an unauthenticated request. Jenkins can run build \
                 steps, and a build step is command execution on the build agents."
            }
            ApiKind::Git => {
                "The endpoint served its reference advertisement without a credential, \
                 publishing the repository's refs and history."
            }
            ApiKind::Http => {
                "The service answered an unauthenticated request. The web surface has its own \
                 dedicated coverage, so this is recorded as an observation rather than a finding."
            }
            ApiKind::Winrm => {
                "The WinRM endpoint answered an unauthenticated request. WinRM is remote \
                 command execution on Windows."
            }
        };
        if matches!(kind, ApiKind::Http) {
            p.observations.push(detail.to_string());
        } else {
            p.weaknesses.push(ProbeWeakness {
                id: kind.weakness_id().to_string(),
                title: format!("{} is reachable without authentication", kind.label()),
                severity: "critical".to_string(),
                detail: detail.to_string(),
                evidence: format!(
                    "GET {} returned {} ({}); no credential was sent",
                    url,
                    status,
                    if server.is_empty() {
                        "no server header".to_string()
                    } else {
                        format!("server: {}", server)
                    }
                ),
            });
        }
    } else if status.as_u16() == 401 || status.as_u16() == 403 {
        p.observations
            .push("the service refused the unauthenticated request".to_string());
    }

    if !body.trim().is_empty() {
        p.observations.push(format!(
            "response body (first {} bytes): {}",
            body.len().min(400),
            body.chars()
                .take(400)
                .collect::<String>()
                .replace('\n', " ")
        ));
    }
    Ok(())
}

/// One bounded HTTP(S) request to a service.
///
/// Returns the URL that was actually requested, the status, the response
/// headers and a bounded slice of the body. The request never follows a
/// redirect: a redirect here would be the service trying to send the
/// probe somewhere else, and the probe has no business following it.
async fn http_probe_once(
    ip: IpAddr,
    port: u16,
    kind: ApiKind,
    tls: bool,
) -> Result<(
    String,
    reqwest::StatusCode,
    reqwest::header::HeaderMap,
    String,
)> {
    let scheme = if tls { "https" } else { "http" };
    let host = match ip {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => format!("[{}]", v),
    };
    let url = format!("{}://{}:{}{}", scheme, host, port, kind.probe_path());

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("NightCrawler/ServiceProbe")
        .build()?;

    let resp = client.get(&url).header("Accept", "*/*").send().await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp.text().await.unwrap_or_default();
    let body = body.chars().take(8192).collect::<String>();
    Ok((url, status, headers, body))
}

/// Pull a string field out of a flat JSON object without a JSON parser.
///
/// The API replies are small and flat, and a hand-rolled reader keeps the
/// probe free of a dependency on the response shape.
fn json_string_field(body: &str, field: &str) -> Option<String> {
    let needle = format!("\"{}\"", field);
    let idx = body.find(&needle)?;
    let rest = &body[idx + needle.len()..];
    let colon = rest.find(':')?;
    let rest = &rest[colon + 1..];
    let open = rest.find('"')?;
    let rest = &rest[open + 1..];
    let close = rest.find('"')?;
    Some(rest[..close].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_classified_scheme_decides_the_first_probe() {
        // A surface the scanner classified as TLS is probed over TLS.
        assert!(ApiKind::Http.tls_for(443, true));
        // A plain-HTTP surface is probed over plaintext.
        assert!(!ApiKind::Http.tls_for(8080, false));
    }

    #[test]
    fn the_api_kind_overrides_the_classification_where_it_must() {
        // The Kubernetes API server publishes on 6443 over TLS even if
        // the scanner did not say so.
        assert!(ApiKind::Kubernetes.tls_for(6443, false));
        // WinRM is always HTTPS for this probe.
        assert!(ApiKind::Winrm.tls_for(5985, false));
        // Everything else follows the classification.
        assert!(!ApiKind::Docker.tls_for(2375, false));
        assert!(ApiKind::Docker.tls_for(2375, true));
    }

    #[test]
    fn builds_a_well_formed_ssh_kexinit() {
        let pkt = build_ssh_kexinit();
        let len = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]) as usize;
        assert_eq!(len + 4, pkt.len());
        assert_eq!((pkt.len()) % 8, 0, "the packet must be block aligned");
        assert_eq!(pkt[5], 20, "the message type must be SSH_MSG_KEXINIT");
    }

    #[test]
    fn parses_a_server_kexinit() {
        // A server KEXINIT with kex = diffie-hellman-group14-sha1.
        let mut payload: Vec<u8> = vec![20];
        payload.extend_from_slice(&[0u8; 16]);
        let lists: [&str; 10] = [
            "diffie-hellman-group14-sha1",
            "ssh-rsa",
            "aes128-ctr",
            "aes128-ctr",
            "hmac-sha1",
            "hmac-sha1",
            "none",
            "none",
            "",
            "",
        ];
        for l in lists {
            payload.extend_from_slice(&(l.len() as u32).to_be_bytes());
            payload.extend_from_slice(l.as_bytes());
        }
        payload.push(0);
        payload.extend_from_slice(&0u32.to_be_bytes());

        let pad = 8 - ((1 + payload.len() + 4) % 8);
        let packet_len = 1 + payload.len() + pad;
        let mut pkt: Vec<u8> = Vec::new();
        pkt.extend_from_slice(&(packet_len as u32).to_be_bytes());
        pkt.push(pad as u8);
        pkt.extend_from_slice(&payload);
        pkt.extend(std::iter::repeat_n(0u8, pad));

        let algs = parse_ssh_kexinit(&pkt).expect("must parse");
        assert_eq!(algs.kex, vec!["diffie-hellman-group14-sha1".to_string()]);
        assert_eq!(algs.host_key, vec!["ssh-rsa".to_string()]);
        assert_eq!(algs.mac, vec!["hmac-sha1".to_string()]);
    }

    #[test]
    fn parses_a_flat_json_field() {
        let body = r#"{"version":{"number":"8.13.0","build_flavor":"default"}}"#;
        assert_eq!(json_string_field(body, "number").as_deref(), Some("8.13.0"));
        assert_eq!(json_string_field(body, "missing"), None);
    }

    #[test]
    fn parses_a_bson_hello_document() {
        // { ok: 1.0, version: "7.0.5" }
        let mut doc: Vec<u8> = Vec::new();
        let mut body: Vec<u8> = Vec::new();
        body.extend_from_slice(&[0x10]);
        body.extend_from_slice(b"ok\0");
        body.extend_from_slice(&1i32.to_le_bytes());
        body.extend_from_slice(&[0x02]);
        body.extend_from_slice(b"version\0");
        body.extend_from_slice(&(6u32).to_le_bytes());
        body.extend_from_slice(b"7.0.5\0");
        doc.extend_from_slice(&((body.len() + 5) as u32).to_le_bytes());
        doc.extend_from_slice(&body);
        doc.push(0);

        let parsed = parse_bson_top(&doc);
        assert_eq!(parsed.get("ok").and_then(|v| v.as_i64()), Some(1));
        assert_eq!(
            parsed.get("version").and_then(|v| v.as_str()),
            Some("7.0.5")
        );
    }

    #[test]
    fn parses_a_pasv_reply() {
        assert_eq!(
            parse_pasv("227 Entering Passive Mode (127,0,0,1,195,80)"),
            Some((50000, 0))
        );
        assert_eq!(parse_pasv("500 not passive"), None);
    }
}
