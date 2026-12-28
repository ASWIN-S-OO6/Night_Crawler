use std::collections::HashSet;

/// Minimal semantic version parse: "8.2p1" -> (8,2,1); "2.4.49" -> (2,4,49).
pub fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let s = s.trim();
    let digits: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_digit() || c == '.' {
                c
            } else {
                ' '
            }
        })
        .collect();
    let mut parts = digits.split_whitespace().flat_map(|p| p.split('.'));
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().unwrap_or(0);
    let patch = parts.next().unwrap_or("0").parse().unwrap_or(0);
    Some((major, minor, patch))
}

/// Is `ver` in [min, max]? (inclusive bounds, None = unbounded)
pub fn version_in(
    ver: (u64, u64, u64),
    min: Option<(u64, u64, u64)>,
    max: Option<(u64, u64, u64)>,
) -> bool {
    if let Some(m) = min {
        if ver < m {
            return false;
        }
    }
    if let Some(m) = max {
        if ver > m {
            return false;
        }
    }
    true
}

pub fn strip_domain(name: &str) -> String {
    name.trim_end_matches('.').to_string()
}

pub fn dedup_str(v: Vec<String>) -> Vec<String> {
    let set: HashSet<String> = v.into_iter().collect();
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort();
    out
}

pub fn sanitize_label(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || " .-_/:@#".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect::<String>()
        .replace(['"', '`', '\n'], "'")
}

/// Extract <title> from HTML (very small best-effort parser).
pub fn html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let after = &body[start..];
    let gt = after.find('>')?;
    let rest = &after[gt + 1..];
    let end = rest.find("</title>")?;
    let title: String = rest[..end]
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string();
    if title.is_empty() {
        None
    } else {
        Some(title)
    }
}

pub fn pct_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .to_string()
}

pub fn now_string() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn timestamp_slug() -> String {
    chrono::Local::now().format("%Y%m%d_%H%M%S").to_string()
}

/// A filesystem-safe directory name for a target.
///
/// Dots are **preserved**: a hostname's dots are meaningful to the operator
/// reading a directory listing (`nightcrawler_example.com_20261120_143000`
/// is instantly recognisable; `nightcrawler_example_com_…` is not). Every
/// character that is not safe in a path component is replaced, and runs of
/// dots are collapsed so the result can never be `.` or `..` — a target
/// input of `..` must not be able to walk out of the output directory.
pub fn safe_dir_name(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    let collapsed = collapse_dots(&out);
    // Strip the separators from both ends so the result is a clean path
    // component (`../../etc/passwd` → `etc_passwd`).
    let trimmed = collapsed.trim_matches(|c| c == '.' || c == '_').to_string();
    if trimmed.is_empty() {
        "target".to_string()
    } else {
        trimmed
    }
}

/// Collapse runs of dots into a single dot.
///
/// `..` is the only dangerous sequence in a path component, and collapsing
/// the run removes it.
pub fn collapse_dots(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_dot = false;
    for c in s.chars() {
        if c == '.' {
            if prev_dot {
                continue;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
        }
        out.push(c);
    }
    out
}

pub fn truncate_chars(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect::<String>() + "…"
    }
}

/// Two-label public suffixes that need a three-label registrable domain.
///
/// A naive "last two labels" rule would turn `shop.example.co.uk` into
/// `co.uk`, which would silently widen the authorised scope to every
/// `*.co.uk` host. The scope gate depends on this function, so the list is
/// deliberately conservative: only suffixes that are unambiguous in practice
/// are listed, and anything unknown falls back to the last two labels.
const MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "co.nz", "net.nz", "org.nz",
    "govt.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "com.br", "net.br", "org.br", "gov.br",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "com.tw", "net.tw", "org.tw",
    "gov.tw", "edu.tw", "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "com.mx",
    "com.ar", "com.co", "com.pe", "com.tr", "com.ua", "com.pl", "co.za", "org.za", "net.za",
    "gov.za", "com.sg", "com.hk", "com.my", "com.vn", "com.ph", "com.sa", "com.eg", "com.pk",
    "com.bd", "com.ng", "com.ke", "com.gh",
];

/// Best-effort "registrable domain" (eTLD+1) for a hostname.
///
/// This is the authority for Night Crawler's scope decisions: the
/// [`crate::scope::ScopePolicy`] authorises the target's registrable domain
/// and its subdomains, so an incorrect registrable domain either widens the
/// authorised perimeter (bad) or narrows it (missing findings). The rule
/// implemented here is "last two labels, unless the last two labels are a
/// known multi-label public suffix, in which case take three".
///
/// This is deliberately *not* a full Public Suffix List implementation —
/// no new dependency is introduced for it — but it covers the suffixes that
/// actually appear in engagement targets and, crucially, fails **closed**:
/// an unrecognised suffix yields the last two labels, which is the
/// conservative choice for the common one-label-suffix case.
pub fn registrable_domain(domain: &str) -> String {
    // An IPv6 literal may arrive bracketed (`[2001:db8::1]`, the URL form)
    // or bare. The brackets are syntax, not part of the address, so they are
    // stripped before the address is parsed — otherwise the literal would
    // fail to parse as an IP and be mistaken for a one-label hostname.
    let d = strip_domain(domain)
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if d.is_empty() {
        return String::new();
    }
    // An IP literal has no registrable domain — it is its own root.
    if d.parse::<std::net::IpAddr>().is_ok() {
        return d;
    }
    let parts: Vec<&str> = d.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return parts.first().copied().unwrap_or("").to_string();
    }
    let last_two = parts[parts.len() - 2..].join(".");
    if MULTI_LABEL_PUBLIC_SUFFIXES.contains(&last_two.as_str()) && parts.len() >= 3 {
        return parts[parts.len() - 3..].join(".");
    }
    last_two
}

/// Split an operator-supplied target into its host and optional port.
///
/// The operator may write `example.com`, `example.com:8443`, `127.0.0.1`,
/// `127.0.0.1:8766`, `[::1]` or `[::1]:8766`.
///
/// This is the **single authority** for that split. It exists because the
/// naive `input.parse::<IpAddr>()` check silently misclassified
/// `127.0.0.1:8766` as a *domain*: the string is not a valid IP literal,
/// so the engine tried to resolve it through DNS, got nothing, and then
/// skipped the entire IP-target workflow — no port scan, no service
/// detection, no web surface, no red-team suites. The engagement against
/// a live web service produced zero findings and a two-turn trace.
///
/// A bare IPv6 literal contains several colons, so the bracket form has to
/// be handled first: `[::1]:443` is host `::1` port `443`, while a bare
/// `::1` is a host with no port at all.
pub fn split_host_port(input: &str) -> (String, Option<u16>) {
    let s = input.trim();
    if s.is_empty() {
        return (String::new(), None);
    }
    // Bracketed IPv6: `[::1]` or `[::1]:443`.
    if s.starts_with('[') {
        if let Some(end) = s.find(']') {
            let host = s[1..end].to_string();
            let port = s[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            return (host, port);
        }
    }
    // A bare IPv6 literal has more than one colon and therefore no port.
    if s.matches(':').count() > 1 {
        return (s.to_string(), None);
    }
    match s.rsplit_once(':') {
        Some((host, port)) => match port.parse::<u16>() {
            Ok(p) => (host.to_string(), Some(p)),
            // `host:not-a-port` is not a port; treat the whole thing as the
            // host rather than guessing.
            Err(_) => (s.to_string(), None),
        },
        None => (s.to_string(), None),
    }
}

/// Is `host` equal to, or a subdomain of, `root`?
///
/// Both sides are compared case-insensitively and without a trailing dot.
/// The comparison is label-aligned, so `example.com.evil.com` is **not**
/// treated as a subdomain of `example.com`.
pub fn host_in_scope(host: &str, root: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    let r = root
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if h.is_empty() || r.is_empty() {
        return false;
    }
    let h = h.to_ascii_lowercase();
    let r = r.to_ascii_lowercase();
    h == r || h.ends_with(&format!(".{r}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domain_takes_the_last_two_labels() {
        assert_eq!(registrable_domain("www.example.com"), "example.com");
        assert_eq!(registrable_domain("example.com"), "example.com");
        assert_eq!(registrable_domain("a.b.c.example.com"), "example.com");
    }

    #[test]
    fn registrable_domain_honours_multi_label_suffixes() {
        assert_eq!(registrable_domain("shop.example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("www.example.com.au"), "example.com.au");
    }

    #[test]
    fn registrable_domain_keeps_ip_literals_intact() {
        assert_eq!(registrable_domain("192.0.2.10"), "192.0.2.10");
        assert_eq!(registrable_domain("[2001:db8::1]"), "2001:db8::1");
    }

    #[test]
    fn registrable_domain_is_case_and_dot_insensitive() {
        assert_eq!(registrable_domain("WWW.Example.COM."), "example.com");
    }

    #[test]
    fn safe_dir_name_keeps_dots_but_cannot_traverse() {
        assert_eq!(safe_dir_name("example.com"), "example.com");
        assert_eq!(safe_dir_name("sub.example.co.uk"), "sub.example.co.uk");
        // Path separators and other unsafe characters are neutralised.
        assert_eq!(safe_dir_name("../../etc/passwd"), "etc_passwd");
        assert_eq!(safe_dir_name("a/b:c"), "a_b_c");
        // A dot-only target can never become `.` or `..`.
        assert_eq!(safe_dir_name(".."), "target");
        assert_eq!(safe_dir_name("."), "target");
        assert!(!safe_dir_name("..").contains(".."));
    }

    /// The target split is the single authority for `host:port`.
    ///
    /// The regression this exists for: `127.0.0.1:8766` failed the
    /// `parse::<IpAddr>()` check, so the engine treated it as a domain,
    /// failed to resolve it through DNS, and skipped the entire IP-target
    /// workflow — the engagement never reached the web surface.
    #[test]
    fn split_host_port_separates_an_explicit_port() {
        assert_eq!(
            split_host_port("127.0.0.1:8766"),
            ("127.0.0.1".to_string(), Some(8766))
        );
        assert_eq!(
            split_host_port("example.com:8443"),
            ("example.com".to_string(), Some(8443))
        );
        assert_eq!(
            split_host_port("127.0.0.1"),
            ("127.0.0.1".to_string(), None)
        );
        assert_eq!(
            split_host_port("example.com"),
            ("example.com".to_string(), None)
        );
    }

    /// A bare IPv6 literal has several colons and carries no port; only the
    /// bracketed URL form carries one.
    #[test]
    fn split_host_port_handles_ipv6() {
        assert_eq!(
            split_host_port("[::1]:8766"),
            ("::1".to_string(), Some(8766))
        );
        assert_eq!(split_host_port("[::1]"), ("::1".to_string(), None));
        assert_eq!(split_host_port("::1"), ("::1".to_string(), None));
        assert_eq!(
            split_host_port("2001:db8::1"),
            ("2001:db8::1".to_string(), None)
        );
    }

    /// A colon that is not a port must not be split off.
    #[test]
    fn split_host_port_does_not_guess_a_port() {
        assert_eq!(
            split_host_port("example.com:notaport"),
            ("example.com:notaport".to_string(), None)
        );
        assert_eq!(split_host_port(""), (String::new(), None));
    }

    #[test]
    fn host_in_scope_is_label_aligned() {
        assert!(host_in_scope("api.example.com", "example.com"));
        assert!(host_in_scope("example.com", "example.com"));
        assert!(!host_in_scope("example.com.evil.com", "example.com"));
        assert!(!host_in_scope("notexample.com", "example.com"));
        assert!(!host_in_scope("", "example.com"));
    }
}
