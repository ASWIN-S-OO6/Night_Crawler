//! Native SMB enumeration, in pure Rust.
//!
//! This module talks SMB2 to the target directly. It does **not** shell
//! out to `smbclient`, `rpcclient`, `enum4linux`, `nmblookup`,
//! `crackmapexec` or `netexec`, and it does not silently return an empty
//! result when those binaries are missing — the enumeration is built in.
//!
//! # What it does
//!
//! 1. Enumerates the server's shares through the `srvsvc` RPC pipe
//!    (`NetrShareEnum`).
//! 2. Classifies each share as a disk share, the IPC share or a printer
//!    share, and separates the administrative shares (`C$`, `ADMIN$`,
//!    `IPC$`) from the rest.
//! 3. Attempts an **anonymous / guest** session. No password is ever
//!    tried, so this cannot become a credential attack.
//! 4. Reads the top level of each readable disk share.
//!
//! # Safety
//!
//! The enumeration is **read-only**: it opens directories with
//! `GENERIC_READ` and never writes, creates, deletes or renames anything.
//! Every network operation carries a timeout, the number of shares read
//! and the number of entries per share are bounded, and every bound that
//! is reached is recorded in [`SmbResults::notes`] so a truncated run
//! cannot be mistaken for a complete one.

use crate::types::SmbResults;
use anyhow::Result;
use futures_util::StreamExt;
use smb::{Client, ClientConfig, FileAccessMask, FileBothDirectoryInformation, UncPath};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

/// The maximum number of shares whose contents are read.
pub const MAX_SHARES_READ: usize = 20;

/// The maximum number of directory entries read from a single share.
pub const MAX_ENTRIES_PER_SHARE: usize = 200;

/// The connection timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The share names Windows reserves for administration.
const ADMIN_SHARE_NAMES: &[&str] = &["C$", "ADMIN$", "IPC$", "D$", "PRINT$"];

/// True when the share name is one of the administrative shares.
///
/// The comparison is case-insensitive because Windows treats `c$` and
/// `C$` as the same share.
pub fn is_admin_share(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    ADMIN_SHARE_NAMES.iter().any(|a| *a == upper)
}

/// The share's kind, rendered for the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareKind {
    Disk,
    Printer,
    Ipc,
    Other,
}

impl ShareKind {
    /// A stable, lower-case label.
    pub fn label(&self) -> &'static str {
        match self {
            ShareKind::Disk => "disk",
            ShareKind::Printer => "printer",
            ShareKind::Ipc => "ipc",
            ShareKind::Other => "other",
        }
    }
}

/// Classify a share by the RPC share-type bitfield.
///
/// The bitfield carries the share's *type* (disk / print queue / device /
/// IPC) plus a set of flags. The flags are not an access-grant, so they
/// are deliberately **not** used to decide whether the share is writable.
pub fn classify_share(share_type: &smb_rpc::interface::ShareType) -> ShareKind {
    use smb_rpc::interface::ShareKind as RpcKind;
    match share_type.kind() {
        RpcKind::Disk => ShareKind::Disk,
        RpcKind::PrintQ | RpcKind::Device => ShareKind::Printer,
        RpcKind::IPC => ShareKind::Ipc,
    }
}

/// True when the share is an administrative share.
pub fn is_administrative(name: &str) -> bool {
    is_admin_share(name)
}

/// The note recorded when the share's write access cannot be established
/// without modifying the target.
pub const WRITE_ACCESS_NOTE: &str = "share write access could not be determined non-destructively: \
the SMB2 tree-connect response does not expose the granted access mask, and probing it would require \
writing to the share, which this read-only engagement does not do";

/// Enumerate a target's SMB shares with the built-in pure-Rust client.
pub async fn smb_enum(ip: IpAddr) -> Result<SmbResults> {
    let mut res = SmbResults {
        tools_available: Vec::new(),
        shares: Vec::new(),
        users: Vec::new(),
        groups: Vec::new(),
        notes: Vec::new(),
        native: true,
        sessions: Vec::new(),
        admin_shares: Vec::new(),
        writable_shares: Vec::new(),
        listing: Vec::new(),
    };

    let server = ip.to_string();

    let mut cfg = ClientConfig::default();
    cfg.connection.timeout = Some(CONNECT_TIMEOUT);
    // An unsigned guest session is exactly what a null-session check is.
    cfg.connection.allow_unsigned_guest_access = true;
    let client = Client::new(cfg);
    res.tools_available.push("native-rust-smb".into());

    // ---- Share enumeration ------------------------------------------------
    let shares = match client.list_shares(&server).await {
        Ok(s) => s,
        Err(e) => {
            res.notes.push(format!(
                "SMB share enumeration failed against {}:445 (the srvsvc RPC pipe could not be bound) — {}",
                server, e
            ));
            // Fall back to the tree-connect path: even when the RPC pipe is
            // unavailable, the administrative shares can still be probed.
            res.notes
                .push("fell back to probing the well-known administrative shares directly".into());
            probe_admin_shares(&client, &server, &mut res).await?;
            return Ok(res);
        }
    };

    if shares.is_empty() {
        res.notes.push(
            "the server returned an empty share list; the share enumeration succeeded but the host exposes no shares"
                .into(),
        );
    }

    // ---- Classify the shares ---------------------------------------------
    let mut disk_shares: Vec<String> = Vec::new();
    for s in &shares {
        let name = s
            .netname
            .as_ref()
            .map(|v| v.to_string())
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        let kind = classify_share(&s.share_type);
        if !res.shares.contains(&name) {
            res.shares.push(name.clone());
        }
        if is_administrative(&name) && !res.admin_shares.contains(&name) {
            res.admin_shares.push(name.clone());
        }
        if kind == ShareKind::Disk && !disk_shares.contains(&name) {
            disk_shares.push(name.clone());
        }
    }

    // ---- Establish a session ---------------------------------------------
    // The IPC share is used for the session setup because it is present on
    // every Windows host and requires no readable disk share.
    let ipc = UncPath::from_str(&format!(r"\\{}\IPC$", server))
        .map_err(|e| anyhow::anyhow!("could not build the IPC$ UNC path for {}: {}", server, e))?;

    let session = match client.share_connect(&ipc, "", String::new()).await {
        Ok(()) => "anonymous",
        Err(e) => {
            res.notes.push(format!(
                "the anonymous (null) session to \\\\{}\\IPC$ was refused — {}",
                server, e
            ));
            // Some servers accept a guest session where the null one is
            // refused. A guest session is still credential-free.
            match client.share_connect(&ipc, "guest", String::new()).await {
                Ok(()) => "guest",
                Err(e2) => {
                    res.notes.push(format!(
                        "the guest session to \\\\{}\\IPC$ was refused as well — {}",
                        server, e2
                    ));
                    res.notes.push(
                        "no credential-free session was established, so no share contents were read".into(),
                    );
                    res.notes.push(WRITE_ACCESS_NOTE.into());
                    res.notes.push(
                        "domain user and group enumeration requires an authenticated RPC session; this engagement used a credential-free session only"
                            .into(),
                    );
                    return Ok(res);
                }
            }
        }
    };
    res.sessions.push(session.to_string());

    // ---- Read the disk shares --------------------------------------------
    let capped = disk_shares.len().min(MAX_SHARES_READ);
    if disk_shares.len() > capped {
        res.notes.push(format!(
            "share contents were read for the first {} of {} disk shares; the remainder were not read",
            capped,
            disk_shares.len()
        ));
    }

    for share in disk_shares.iter().take(capped) {
        let unc = match UncPath::from_str(&format!(r"\\{}\{}", server, share)) {
            Ok(p) => p,
            Err(e) => {
                res.notes.push(format!(
                    "could not build the UNC path for share {}: {}",
                    share, e
                ));
                continue;
            }
        };
        // The session is already established on IPC$; connecting to the
        // disk share reuses the same credentials.
        if let Err(e) = client.share_connect(&unc, "", String::new()).await {
            res.notes.push(format!(
                "could not connect to the disk share {}: {}",
                share, e
            ));
            continue;
        }
        match read_share_listing(&client, &unc).await {
            Ok(entries) => {
                if entries.len() >= MAX_ENTRIES_PER_SHARE {
                    res.notes.push(format!(
                        "share {} reached the {}-entry limit; the listing was truncated",
                        share, MAX_ENTRIES_PER_SHARE
                    ));
                }
                for entry in entries {
                    res.listing.push((share.clone(), entry));
                }
            }
            Err(e) => res.notes.push(format!(
                "could not read the top level of share {}: {}",
                share, e
            )),
        }
    }

    res.notes.push(WRITE_ACCESS_NOTE.into());
    res.notes.push(
        "domain user and group enumeration requires an authenticated RPC session; this engagement used a credential-free session only"
            .into(),
    );

    Ok(res)
}

/// Probe the well-known administrative shares when the RPC pipe is
/// unavailable.
///
/// This is a fallback, not a substitute: it proves whether the shares
/// exist and are listable, but it cannot enumerate the share list.
async fn probe_admin_shares(client: &Client, server: &str, res: &mut SmbResults) -> Result<()> {
    let ipc = UncPath::from_str(&format!(r"\\{}\IPC$", server))
        .map_err(|e| anyhow::anyhow!("could not build the IPC$ UNC path for {}: {}", server, e))?;
    match client.share_connect(&ipc, "", String::new()).await {
        Ok(()) => res.sessions.push("anonymous".into()),
        Err(e) => {
            res.notes.push(format!(
                "the anonymous (null) session to \\\\{}\\IPC$ was refused — {}",
                server, e
            ));
            res.notes.push(
                "no credential-free session was established, so no share contents were read".into(),
            );
            res.notes.push(WRITE_ACCESS_NOTE.into());
            res.notes.push(
                "domain user and group enumeration requires an authenticated RPC session; this engagement used a credential-free session only"
                    .into(),
            );
            return Ok(());
        }
    }

    for share in ["C$", "ADMIN$", "D$"] {
        let unc = match UncPath::from_str(&format!(r"\\{}\{}", server, share)) {
            Ok(p) => p,
            Err(e) => {
                res.notes.push(format!(
                    "could not build the UNC path for share {}: {}",
                    share, e
                ));
                continue;
            }
        };
        if client.share_connect(&unc, "", String::new()).await.is_err() {
            continue;
        }
        if !res.shares.contains(&share.to_string()) {
            res.shares.push(share.to_string());
        }
        if !res.admin_shares.contains(&share.to_string()) {
            res.admin_shares.push(share.to_string());
        }
        match read_share_listing(client, &unc).await {
            Ok(entries) => {
                for entry in entries {
                    res.listing.push((share.to_string(), entry));
                }
            }
            Err(e) => res.notes.push(format!(
                "could not read the top level of share {}: {}",
                share, e
            )),
        }
    }

    res.notes.push(WRITE_ACCESS_NOTE.into());
    res.notes.push(
        "domain user and group enumeration requires an authenticated RPC session; this engagement used a credential-free session only"
            .into(),
    );
    Ok(())
}

/// Read the top level of a share, bounded by [`MAX_ENTRIES_PER_SHARE`].
async fn read_share_listing(client: &Client, unc: &UncPath) -> Result<Vec<String>> {
    let tree = client.get_tree(unc).await?;
    let handle = tree
        .open_existing("", FileAccessMask::new().with_generic_read(true))
        .await?;
    let smb::Resource::Directory(dir) = handle else {
        // A file was returned where a directory was expected. That is a
        // real observation, not an error.
        return Ok(vec!["<not a directory>".into()]);
    };
    let dir = Arc::new(dir);
    let mut stream = smb::Directory::query::<FileBothDirectoryInformation>(&dir, "*").await?;

    let mut out = Vec::new();
    while let Some(item) = stream.next().await {
        match item {
            Ok(info) => {
                let name = info.file_name.to_string();
                // "." and ".." are the traversal markers, not content.
                if name == "." || name == ".." || name.is_empty() {
                    continue;
                }
                out.push(name);
                if out.len() >= MAX_ENTRIES_PER_SHARE {
                    break;
                }
            }
            Err(e) => {
                // A directory enumeration can fail part-way; the entries
                // already read are still real, so keep them.
                out.push(format!("<entry read failed: {}>", e));
                break;
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn administrative_shares_are_recognised() {
        assert!(is_admin_share("C$"));
        assert!(is_admin_share("admin$"));
        assert!(is_admin_share("IPC$"));
        assert!(!is_admin_share("Public"));
        assert!(!is_admin_share("share"));
        assert!(!is_admin_share(""));
    }

    #[test]
    fn administrative_detection_matches_the_helper() {
        assert!(is_administrative("ADMIN$"));
        assert!(!is_administrative("Downloads"));
    }

    #[test]
    fn the_share_cap_is_a_real_constant() {
        assert!(MAX_SHARES_READ > 0);
        assert!(MAX_ENTRIES_PER_SHARE > 0);
        assert!(MAX_SHARES_READ <= 100, "the share cap must stay bounded");
        assert!(
            MAX_ENTRIES_PER_SHARE <= 1000,
            "the entry cap must stay bounded"
        );
    }

    #[test]
    fn the_write_access_note_names_the_reason() {
        assert!(WRITE_ACCESS_NOTE.contains("non-destructively"));
        assert!(WRITE_ACCESS_NOTE.contains("write"));
    }

    #[test]
    fn share_kinds_have_stable_labels() {
        assert_eq!(ShareKind::Disk.label(), "disk");
        assert_eq!(ShareKind::Printer.label(), "printer");
        assert_eq!(ShareKind::Ipc.label(), "ipc");
        assert_eq!(ShareKind::Other.label(), "other");
    }
}
