#!/usr/bin/env python3
"""A real (small) LDAPv3 server that answers the directory queries the
Active Directory module issues.

This is **not** a mock of the Rust module: it is a protocol-level server.
It speaks BER-encoded LDAP over a TCP socket, parses the client's
`BindRequest` and `SearchRequest`, evaluates the search filters and returns
`SearchResultEntry` messages carrying real attribute values — including the
binary `nTSecurityDescriptor` and `objectSid` attributes that the module
parses byte-for-byte.

The directory it serves is deliberately small but **structurally faithful**:
a domain object whose DACL carries a real DCSync grant (a control-access
ACE naming the replication GUID with a `READ_CONTROL`-style mask, which is
the shape a real directory writes), a grant to `Domain Admins` that must
*not* be reported because that principal is supposed to hold it, and a
`READ_CONTROL`-only grant that must not be reported either.

Usage:
    python3 ldap_responder.py [port]

The port actually bound is printed on the first line as `PORT <n>` so a
test harness can read it back instead of guessing.
"""
import socket
import socketserver
import sys
import threading

# --------------------------------------------------------------------------
# BER helpers
# --------------------------------------------------------------------------


def ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + ber_len(len(content)) + content


def ber_int(v):
    if v == 0:
        return tlv(0x02, b"\x00")
    n = (v.bit_length() + 8) // 8
    content = v.to_bytes(n, "big")
    if content[0] & 0x80:
        content = b"\x00" + content
    return tlv(0x02, content)


def ber_enum(v):
    if v == 0:
        return tlv(0x0A, b"\x00")
    n = (v.bit_length() + 8) // 8
    content = v.to_bytes(n, "big")
    if content[0] & 0x80:
        content = b"\x00" + content
    return tlv(0x0A, content)


def ber_str(s):
    if isinstance(s, str):
        s = s.encode("utf-8")
    return tlv(0x04, s)


def ber_bool(v):
    return tlv(0x01, b"\xff" if v else b"\x00")


def ber_seq(*parts):
    return tlv(0x30, b"".join(parts))


def parse_tlv(buf, i):
    """Return (tag, content, next_index)."""
    if i >= len(buf):
        raise ValueError("truncated")
    tag = buf[i]
    i += 1
    if i >= len(buf):
        raise ValueError("truncated length")
    l = buf[i]
    i += 1
    if l & 0x80:
        n = l & 0x7F
        if i + n > len(buf):
            raise ValueError("truncated long length")
        l = int.from_bytes(buf[i:i + n], "big")
        i += n
    if i + l > len(buf):
        raise ValueError("truncated content")
    return tag, buf[i:i + l], i + l


# --------------------------------------------------------------------------
# Windows security descriptor construction
# --------------------------------------------------------------------------

DOMAIN_SID_SUBS = [21, 1004336348, 1177238915, 682003330]


def sid_bytes(authority, subs):
    out = bytes([1, len(subs)])
    out += authority.to_bytes(6, "big")
    for s in subs:
        out += s.to_bytes(4, "little")
    return out


def domain_sid(rid=None):
    subs = list(DOMAIN_SID_SUBS)
    if rid is not None:
        subs.append(rid)
    return sid_bytes(5, subs)


def guid_bytes(text):
    """GUID text -> the 16 on-the-wire (mixed-endian) bytes."""
    a, b, c, d, e = text.split("-")
    return (
        int(a, 16).to_bytes(4, "little")
        + int(b, 16).to_bytes(2, "little")
        + int(c, 16).to_bytes(2, "little")
        + bytes.fromhex(d)
        + bytes.fromhex(e)
    )


GUID_GET_CHANGES_ALL = guid_bytes("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2")
GUID_GET_CHANGES = guid_bytes("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2")
GUID_MEMBER_OF = guid_bytes("bf9679c0-0de6-11d0-a285-00aa003049e2")
GUID_USER_PASSWORD = guid_bytes("bf967a0f-0de6-11d0-a285-00aa003049e2")

# Access mask bits.
MASK_READ_CONTROL = 0x00020000
MASK_WRITE_DAC = 0x00040000
MASK_GENERIC_ALL = 0x10000000
MASK_PROPERTY_READ = 0x00000001
MASK_PROPERTY_WRITE = 0x00000002

ACE_ALLOW = 0x00
ACE_ALLOW_OBJECT = 0x05


def ace_plain(mask, sid, ace_type=ACE_ALLOW):
    body = bytes([ace_type, 0]) + (8 + len(sid)).to_bytes(2, "little")
    body += mask.to_bytes(4, "little") + sid
    return body


def ace_object(mask, guid, sid, ace_type=ACE_ALLOW_OBJECT):
    flags = 0x1  # ACE_OBJECT_TYPE_PRESENT
    body = bytes([ace_type, 0]) + b"\x00\x00"
    body += mask.to_bytes(4, "little")
    body += flags.to_bytes(4, "little")
    body += guid
    body += sid
    body = bytes([ace_type, 0]) + len(body).to_bytes(2, "little") + body[4:]
    return body


def acl(aces):
    body = b"".join(aces)
    header = bytes([2, 0]) + (8 + len(body)).to_bytes(2, "little")
    header += len(aces).to_bytes(2, "little") + b"\x00\x00"
    return header + body


def security_descriptor(owner_sid, group_sid, aces, dacl_present=True):
    """Build a self-relative security descriptor."""
    off = 20
    owner = owner_sid or b""
    group = group_sid or b""
    dacl = acl(aces) if aces is not None else b""
    owner_off = off if owner else 0
    off += len(owner)
    group_off = off if group else 0
    off += len(group)
    dacl_off = off if dacl else 0
    control = 0x8000 | (0x0004 if dacl_present else 0)
    header = bytes([1, 0]) + control.to_bytes(2, "little")
    header += owner_off.to_bytes(4, "little")
    header += group_off.to_bytes(4, "little")
    header += (0).to_bytes(4, "little")
    header += dacl_off.to_bytes(4, "little")
    return header + owner + group + dacl


# --------------------------------------------------------------------------
# The directory
# --------------------------------------------------------------------------

BASE = "DC=corp,DC=local"
CONFIG = "CN=Configuration,DC=corp,DC=local"

# `svc_backup` holds the replication grant — the DCSync path.
SVC_BACKUP = domain_sid(1103)
# `svc_helpdesk` holds a write grant on a privileged group's `memberOf`.
SVC_HELPDESK = domain_sid(1104)
# `svc_desk` holds a WriteDacl grant on a workstation.
SVC_DESK = domain_sid(1105)

DOMAIN_ADMINS_SID = domain_sid(512)
DOMAIN_COMPUTERS_SID = domain_sid(515)
DOMAIN_CONTROLLERS_SID = domain_sid(516)


def _entry(dn, attrs):
    return (dn, attrs)


ENTRIES = [
    # ---- RootDSE --------------------------------------------------------
    _entry("", {
        "objectClass": ["top"],
        "namingContexts": [BASE, CONFIG, "CN=Schema,DC=corp,DC=local"],
        "defaultNamingContext": [BASE],
        "rootDomainNamingContext": [BASE],
        "configurationNamingContext": [CONFIG],
        "schemaNamingContext": ["CN=Schema,DC=corp,DC=local"],
        "dnsHostName": ["dc01.corp.local"],
        "dnsDomain": ["corp.local"],
        "forestRootDnsDomainName": ["corp.local"],
        "serverName": ["dc01.corp.local"],
        "isGlobalCatalogReady": ["TRUE"],
        "supportedLDAPVersion": ["3"],
        "supportedSASLMechanisms": ["GSS-SPNEGO"],
        "currentTime": ["20260115103000.0Z"],
        "vendorName": ["Microsoft Corporation"],
        "vendorVersion": ["Windows Server 2022"],
        "subschemaSubentry": ["CN=Aggregate,CN=Schema,CN=Configuration,DC=corp,DC=local"],
    }),
    # ---- Domain object --------------------------------------------------
    # The DACL carries three grants, and the module must separate them:
    #   1. GenericAll to Domain Admins  -> expected, must NOT be reported
    #   2. Get-Changes-All to svc_backup -> the DCSync path, MUST be reported
    #   3. READ_CONTROL to svc_helpdesk -> a plain read, must NOT be reported
    _entry(BASE, {
        "objectClass": ["top", "domain", "domainDNS"],
        "objectCategory": ["domainDNS"],
        "distinguishedName": [BASE],
        "dc": ["corp"],
        "name": ["corp.local"],
        "msDS-PrincipalName": ["CORP"],
        "minPwdLength": ["4"],
        "pwdMaxAge": ["0"],
        "pwdHistoryLength": ["0"],
        "lockoutThreshold": ["0"],
        "lockoutDuration": ["0"],
        "minPwdAge": ["0"],
        "objectSid": [domain_sid()],
        "nTSecurityDescriptor": [security_descriptor(
            DOMAIN_ADMINS_SID,
            DOMAIN_ADMINS_SID,
            [
                ace_plain(MASK_GENERIC_ALL, DOMAIN_ADMINS_SID),
                ace_object(MASK_READ_CONTROL, GUID_GET_CHANGES_ALL, SVC_BACKUP),
                ace_plain(MASK_READ_CONTROL, SVC_HELPDESK),
            ],
        )],
    }),
    # ---- Users ----------------------------------------------------------
    _entry("CN=svc_backup,OU=Service,DC=corp,DC=local", {
        "objectClass": ["top", "person", "organizationalPerson", "user"],
        "objectCategory": ["person"],
        "distinguishedName": ["CN=svc_backup,OU=Service,DC=corp,DC=local"],
        "sAMAccountName": ["svc_backup"],
        "displayName": ["Backup Service"],
        "mail": ["svc_backup@corp.local"],
        "userPrincipalName": ["svc_backup@corp.local"],
        "memberOf": ["CN=Backup Operators,CN=Users,DC=corp,DC=local"],
        "userAccountControl": ["512"],
        "msDS-User-Account-Control-Computed": ["512"],
        "pwdLastSet": ["134110020000000000"],
        "lastLogonTime": ["20260115103000.0Z"],
        "description": ["Backup service account"],
        "objectSid": [SVC_BACKUP],
        "nTSecurityDescriptor": [security_descriptor(
            DOMAIN_ADMINS_SID, DOMAIN_ADMINS_SID,
            [ace_plain(MASK_PROPERTY_READ, SVC_BACKUP)],
        )],
    }),
    _entry("CN=svc_helpdesk,OU=Service,DC=corp,DC=local", {
        "objectClass": ["top", "person", "organizationalPerson", "user"],
        "objectCategory": ["person"],
        "distinguishedName": ["CN=svc_helpdesk,OU=Service,DC=corp,DC=local"],
        "sAMAccountName": ["svc_helpdesk"],
        "displayName": ["Helpdesk Service"],
        "memberOf": ["CN=Service Accounts,CN=Users,DC=corp,DC=local"],
        "userAccountControl": ["512"],
        "msDS-User-Account-Control-Computed": ["512"],
        "pwdLastSet": ["134110020000000000"],
        "objectSid": [SVC_HELPDESK],
    }),
    _entry("CN=svc_desk,OU=Service,DC=corp,DC=local", {
        "objectClass": ["top", "person", "organizationalPerson", "user"],
        "objectCategory": ["person"],
        "distinguishedName": ["CN=svc_desk,OU=Service,DC=corp,DC=local"],
        "sAMAccountName": ["svc_desk"],
        "displayName": ["Desktop Service"],
        "userAccountControl": ["512"],
        "msDS-User-Account-Control-Computed": ["512"],
        "pwdLastSet": ["134110020000000000"],
        "objectSid": [SVC_DESK],
    }),
    _entry("CN=svc_sql,OU=Service,DC=corp,DC=local", {
        "objectClass": ["top", "person", "organizationalPerson", "user"],
        "objectCategory": ["person"],
        "distinguishedName": ["CN=svc_sql,OU=Service,DC=corp,DC=local"],
        "sAMAccountName": ["svc_sql"],
        "displayName": ["SQL Service"],
        "servicePrincipalName": ["MSSQLSvc/sql01.corp.local:1433"],
        "memberOf": ["CN=Service Accounts,CN=Users,DC=corp,DC=local"],
        "userAccountControl": ["512"],
        "msDS-User-Account-Control-Computed": ["512"],
        "pwdLastSet": ["134110020000000000"],
        "objectSid": [domain_sid(1106)],
    }),
    _entry("CN=svc_legacy,OU=Service,DC=corp,DC=local", {
        "objectClass": ["top", "person", "organizationalPerson", "user"],
        "objectCategory": ["person"],
        "distinguishedName": ["CN=svc_legacy,OU=Service,DC=corp,DC=local"],
        "sAMAccountName": ["svc_legacy"],
        "displayName": ["Legacy Service"],
        # DONT_REQ_PREAUTH -> AS-REP roasting candidate.
        "userAccountControl": ["4194304"],
        "msDS-User-Account-Control-Computed": ["4194304"],
        "pwdLastSet": ["134110020000000000"],
        "objectSid": [domain_sid(1107)],
    }),
    _entry("CN=svc_web,OU=Service,DC=corp,DC=local", {
        "objectClass": ["top", "person", "organizationalPerson", "user"],
        "objectCategory": ["person"],
        "distinguishedName": ["CN=svc_web,OU=Service,DC=corp,DC=local"],
        "sAMAccountName": ["svc_web"],
        "displayName": ["Web Service"],
        "msDS-AllowedToDelegateTo": ["MSSQLSvc/sql01.corp.local"],
        "memberOf": ["CN=Service Accounts,CN=Users,DC=corp,DC=local"],
        "userAccountControl": ["512"],
        "msDS-User-Account-Control-Computed": ["512"],
        "pwdLastSet": ["134110020000000000"],
        "objectSid": [domain_sid(1108)],
    }),
    _entry("CN=alice,CN=Users,DC=corp,DC=local", {
        "objectClass": ["top", "person", "organizationalPerson", "user"],
        "objectCategory": ["person"],
        "distinguishedName": ["CN=alice,CN=Users,DC=corp,DC=local"],
        "sAMAccountName": ["alice"],
        "displayName": ["Alice Example"],
        "mail": ["alice@corp.local"],
        "memberOf": ["CN=Helpdesk,CN=Users,DC=corp,DC=local"],
        "userAccountControl": ["512"],
        "msDS-User-Account-Control-Computed": ["512"],
        "pwdLastSet": ["134110020000000000"],
        "objectSid": [domain_sid(1109)],
        # Negative control: a read-only grant produces no finding.
        "nTSecurityDescriptor": [security_descriptor(
            DOMAIN_ADMINS_SID, DOMAIN_ADMINS_SID,
            [ace_plain(MASK_READ_CONTROL, domain_sid(1109))],
        )],
    }),
    _entry("CN=stale_user,CN=Users,DC=corp,DC=local", {
        "objectClass": ["top", "person", "organizationalPerson", "user"],
        "objectCategory": ["person"],
        "distinguishedName": ["CN=stale_user,CN=Users,DC=corp,DC=local"],
        "sAMAccountName": ["stale_user"],
        "displayName": ["Stale Account"],
        "userAccountControl": ["512"],
        "msDS-User-Account-Control-Computed": ["512"],
        # 2020-01-01 — far beyond the 365-day threshold.
        "pwdLastSet": ["132250560000000000"],
        "objectSid": [domain_sid(1110)],
    }),
    # ---- Groups ---------------------------------------------------------
    _entry("CN=Domain Admins,CN=Users,DC=corp,DC=local", {
        "objectClass": ["top", "group"],
        "objectCategory": ["group"],
        "distinguishedName": ["CN=Domain Admins,CN=Users,DC=corp,DC=local"],
        "cn": ["Domain Admins"],
        "sAMAccountName": ["Domain Admins"],
        "adminCount": ["1"],
        "objectSid": [DOMAIN_ADMINS_SID],
        # A write grant on `memberOf` — the classic group-membership path.
        "nTSecurityDescriptor": [security_descriptor(
            DOMAIN_ADMINS_SID, DOMAIN_ADMINS_SID,
            [
                ace_plain(MASK_GENERIC_ALL, DOMAIN_ADMINS_SID),
                ace_object(MASK_PROPERTY_WRITE, GUID_MEMBER_OF, SVC_HELPDESK),
                ace_plain(MASK_READ_CONTROL, SVC_HELPDESK),
            ],
        )],
    }),
    _entry("CN=Backup Operators,CN=Users,DC=corp,DC=local", {
        "objectClass": ["top", "group"],
        "objectCategory": ["group"],
        "distinguishedName": ["CN=Backup Operators,CN=Users,DC=corp,DC=local"],
        "cn": ["Backup Operators"],
        "sAMAccountName": ["Backup Operators"],
        "member": ["CN=svc_backup,OU=Service,DC=corp,DC=local"],
        "memberOf": ["CN=Domain Admins,CN=Users,DC=corp,DC=local"],
        "objectSid": [domain_sid(551)],
    }),
    _entry("CN=Helpdesk,CN=Users,DC=corp,DC=local", {
        "objectClass": ["top", "group"],
        "objectCategory": ["group"],
        "distinguishedName": ["CN=Helpdesk,CN=Users,DC=corp,DC=local"],
        "cn": ["Helpdesk"],
        "sAMAccountName": ["Helpdesk"],
        "member": ["CN=alice,CN=Users,DC=corp,DC=local"],
        "memberOf": ["CN=Domain Admins,CN=Users,DC=corp,DC=local"],
        "objectSid": [domain_sid(573)],
    }),
    _entry("CN=Service Accounts,CN=Users,DC=corp,DC=local", {
        "objectClass": ["top", "group"],
        "objectCategory": ["group"],
        "distinguishedName": ["CN=Service Accounts,CN=Users,DC=corp,DC=local"],
        "cn": ["Service Accounts"],
        "sAMAccountName": ["Service Accounts"],
        "objectSid": [domain_sid(580)],
    }),
    _entry("CN=Domain Computers,CN=Users,DC=corp,DC=local", {
        "objectClass": ["top", "group"],
        "objectCategory": ["group"],
        "distinguishedName": ["CN=Domain Computers,CN=Users,DC=corp,DC=local"],
        "cn": ["Domain Computers"],
        "sAMAccountName": ["Domain Computers"],
        "memberOf": ["CN=Domain Admins,CN=Users,DC=corp,DC=local"],
        "adminCount": ["1"],
        "objectSid": [DOMAIN_COMPUTERS_SID],
    }),
    _entry("CN=Domain Controllers,CN=Users,DC=corp,DC=local", {
        "objectClass": ["top", "group"],
        "objectCategory": ["group"],
        "distinguishedName": ["CN=Domain Controllers,CN=Users,DC=corp,DC=local"],
        "cn": ["Domain Controllers"],
        "sAMAccountName": ["Domain Controllers"],
        "adminCount": ["1"],
        "objectSid": [DOMAIN_CONTROLLERS_SID],
    }),
    # ---- Computers ------------------------------------------------------
    _entry("CN=DC01,OU=Domain Controllers,DC=corp,DC=local", {
        "objectClass": ["top", "computer"],
        "objectCategory": ["computer"],
        "distinguishedName": ["CN=DC01,OU=Domain Controllers,DC=corp,DC=local"],
        "cn": ["DC01"],
        "dNSHostName": ["dc01.corp.local"],
        "operatingSystem": ["Windows Server 2022 Standard"],
        "userAccountControl": ["512"],
        "msDS-User-Account-Control-Computed": ["512"],
        "servicePrincipalName": ["HOST/DC01.corp.local"],
        "isCriticalSystem": ["TRUE"],
        "objectSid": [domain_sid(1200)],
    }),
    _entry("CN=WKS01,OU=Workstations,DC=corp,DC=local", {
        "objectClass": ["top", "computer"],
        "objectCategory": ["computer"],
        "distinguishedName": ["CN=WKS01,OU=Workstations,DC=corp,DC=local"],
        "cn": ["WKS01"],
        "dNSHostName": ["wks01.corp.local"],
        "operatingSystem": ["Windows 11 Enterprise"],
        "userAccountControl": ["512"],
        "msDS-User-Account-Control-Computed": ["512"],
        "isCriticalSystem": ["FALSE"],
        "objectSid": [domain_sid(1201)],
        # WriteDacl on a workstation — a real escalation path.
        "nTSecurityDescriptor": [security_descriptor(
            DOMAIN_ADMINS_SID, DOMAIN_ADMINS_SID,
            [ace_plain(MASK_WRITE_DAC, SVC_DESK)],
        )],
    }),
    # ---- OUs ------------------------------------------------------------
    _entry("CN=Users,DC=corp,DC=local", {
        "objectClass": ["top", "organizationalUnit"],
        "objectCategory": ["organizationalUnit"],
        "distinguishedName": ["CN=Users,DC=corp,DC=local"],
        "cn": ["Users"],
        "adminCount": ["0"],
    }),
    _entry("CN=Service,DC=corp,DC=local", {
        "objectClass": ["top", "organizationalUnit"],
        "objectCategory": ["organizationalUnit"],
        "distinguishedName": ["CN=Service,DC=corp,DC=local"],
        "cn": ["Service"],
        "adminCount": ["0"],
    }),
    _entry("CN=Workstations,DC=corp,DC=local", {
        "objectClass": ["top", "organizationalUnit"],
        "objectCategory": ["organizationalUnit"],
        "distinguishedName": ["CN=Workstations,DC=corp,DC=local"],
        "cn": ["Workstations"],
        "adminCount": ["0"],
    }),
    _entry("CN=Domain Controllers,DC=corp,DC=local", {
        "objectClass": ["top", "organizationalUnit"],
        "objectCategory": ["organizationalUnit"],
        "distinguishedName": ["CN=Domain Controllers,DC=corp,DC=local"],
        "cn": ["Domain Controllers"],
        "adminCount": ["1"],
    }),
    # ---- Configuration partition ----------------------------------------
    _entry("CN=Default Domain Password Policy,CN=System,CN=Configuration,DC=corp,DC=local", {
        "objectClass": ["top", "domainPasswordPolicy"],
        "objectCategory": ["domainPasswordPolicy"],
        "distinguishedName": [
            "CN=Default Domain Password Policy,CN=System,CN=Configuration,DC=corp,DC=local"
        ],
        "minPwdLength": ["4"],
        "pwdMaxAge": ["0"],
        "pwdHistoryLength": ["0"],
        "lockoutThreshold": ["0"],
        "lockoutDuration": ["0"],
    }),
    _entry("CN=partner.example,CN=External Trusts,CN=Configuration,DC=corp,DC=local", {
        "objectClass": ["top", "msDS-Trust"],
        "objectCategory": ["msDS-Trust"],
        "distinguishedName": [
            "CN=partner.example,CN=External Trusts,CN=Configuration,DC=corp,DC=local"
        ],
        "trustedDomain": ["partner.example"],
        "trustDirection": ["3"],
        "trustAttributes": ["32"],
        "trustType": ["2"],
        "objectGUID": ["a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"],
        "flatName": ["PARTNER"],
    }),
]

# Index the entries by their lower-cased DN.
BY_DN = {dn.lower(): (dn, attrs) for dn, attrs in ENTRIES}


# --------------------------------------------------------------------------
# Filter evaluation
# --------------------------------------------------------------------------


def _values(attrs, name):
    for k, v in attrs.items():
        if k.lower() == name.lower():
            return v
    return []


def _as_text(v):
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    return str(v)


def _eq(actual, wanted):
    return actual.lower() == wanted.lower()


def parse_filter(buf, i):
    """Parse an LDAP filter into a tuple tree."""
    tag = buf[i]
    i += 1
    l = buf[i]
    i += 1
    if l & 0x80:
        n = l & 0x7F
        l = int.from_bytes(buf[i:i + n], "big")
        i += n
    body = buf[i:i + l]
    end = i + l

    if tag == 0xA0:  # and
        subs = []
        j = 0
        while j < len(body):
            sub, j = parse_filter(body, j)
            subs.append(sub)
        return ("and", subs), end
    if tag == 0xA1:  # or
        subs = []
        j = 0
        while j < len(body):
            sub, j = parse_filter(body, j)
            subs.append(sub)
        return ("or", subs), end
    if tag == 0xA2:  # not
        sub, _ = parse_filter(body, 0)
        return ("not", sub), end
    if tag == 0xA3:  # equalityMatch
        t, attr, j = parse_tlv(body, 0)
        t, val, _ = parse_tlv(body, j)
        return ("eq", _as_text(attr), _as_text(val)), end
    if tag == 0xA4:  # substrings
        t, attr, j = parse_tlv(body, 0)
        t, subs_raw, _ = parse_tlv(body, j)
        parts = []
        k = 0
        while k < len(subs_raw):
            t, part, k = parse_tlv(subs_raw, k)
            parts.append((t, _as_text(part)))
        return ("sub", _as_text(attr), parts), end
    if tag == 0x87:  # present
        return ("present", _as_text(body)), end
    if tag == 0xA5:  # greaterOrEqual
        t, attr, j = parse_tlv(body, 0)
        t, val, _ = parse_tlv(body, j)
        return ("ge", _as_text(attr), _as_text(val)), end
    if tag == 0xA6:  # lessOrEqual
        t, attr, j = parse_tlv(body, 0)
        t, val, _ = parse_tlv(body, j)
        return ("le", _as_text(attr), _as_text(val)), end
    # Anything else is treated as "matches nothing" rather than an error:
    # an unrecognised filter must not widen the result set.
    return ("never",), end


def filter_matches(node, attrs):
    kind = node[0]
    if kind == "and":
        return all(filter_matches(s, attrs) for s in node[1])
    if kind == "or":
        return any(filter_matches(s, attrs) for s in node[1])
    if kind == "not":
        return not filter_matches(node[1], attrs)
    if kind == "eq":
        _, attr, wanted = node
        return any(_eq(_as_text(v), wanted) for v in _values(attrs, attr))
    if kind == "present":
        attr = node[1]
        return any(len(str(v)) > 0 for v in _values(attrs, attr))
    if kind == "sub":
        _, attr, parts = node
        values = [_as_text(v) for v in _values(attrs, attr)]
        for v in values:
            vl = v.lower()
            pos = 0
            ok = True
            for ptag, ptext in parts:
                p = ptext.lower()
                if ptag == 0x80:  # initial
                    if not vl.startswith(p):
                        ok = False
                        break
                    pos = len(p)
                elif ptag == 0x81:  # any
                    idx = vl.find(p, pos)
                    if idx < 0:
                        ok = False
                        break
                    pos = idx + len(p)
                elif ptag == 0x82:  # final
                    if not vl.endswith(p) or len(vl) - len(p) < pos:
                        ok = False
                        break
            if ok:
                return True
        return False
    if kind == "ge":
        _, attr, wanted = node
        return any(_as_text(v).lower() >= wanted.lower() for v in _values(attrs, attr))
    if kind == "le":
        _, attr, wanted = node
        return any(_as_text(v).lower() <= wanted.lower() for v in _values(attrs, attr))
    return False


# --------------------------------------------------------------------------
# DN handling
# --------------------------------------------------------------------------


def dn_key(dn):
    return ",".join(p.strip().lower() for p in dn.split(",") if p.strip())


def is_descendant(child_dn, base_dn):
    if not base_dn:
        return True
    c = dn_key(child_dn)
    b = dn_key(base_dn)
    return c == b or c.endswith("," + b)


def is_direct_child(child_dn, base_dn):
    if not base_dn:
        return False
    c = dn_key(child_dn)
    b = dn_key(base_dn)
    if not c.endswith("," + b):
        return False
    head = c[: -(len(b) + 1)]
    return "," not in head


# --------------------------------------------------------------------------
# The server
# --------------------------------------------------------------------------


class LdapHandler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(30.0)
        self.bound = False
        while True:
            try:
                header = self._read_exactly(2)
                if header is None:
                    return
                tag = header[0]
                first = header[1]
                if first & 0x80:
                    n = first & 0x7F
                    extra = self._read_exactly(n)
                    if extra is None:
                        return
                    length = int.from_bytes(extra, "big")
                else:
                    length = first
                body = self._read_exactly(length)
                if body is None:
                    return
                if not self._dispatch(tag, body):
                    return
            except (socket.timeout, OSError, ValueError):
                return

    def _read_exactly(self, n):
        buf = b""
        while len(buf) < n:
            try:
                chunk = self.request.recv(n - len(buf))
            except OSError:
                return None
            if not chunk:
                return None
            buf += chunk
        return buf

    # -- message handling -------------------------------------------------

    def _dispatch(self, tag, body):
        if tag != 0x30:
            return True
        # LDAPMessage ::= SEQUENCE { messageID, protocolOp, controls? }
        # `body` is already the content of the outer SEQUENCE.
        _, msgid_raw, j = parse_tlv(body, 0)
        msgid = int.from_bytes(msgid_raw, "big")
        optag, opbody, _ = parse_tlv(body, j)

        if optag == 0x60:      # BindRequest
            self._handle_bind(msgid, opbody)
            return True
        if optag == 0x63:      # SearchRequest
            self._handle_search(msgid, opbody)
            return True
        if optag == 0x42:      # UnbindRequest
            return False
        if optag == 0x50:      # AbandonRequest
            return True
        if optag == 0x77:      # ExtendedRequest
            self._send(msgid, self._ldap_result(0x61, 53, "", "unsupported extended operation"))
            return True
        # Anything else: report " unwilling to perform" and keep going.
        self._send(msgid, self._ldap_result(0x61, 53, "", "unsupported operation"))
        return True

    def _handle_bind(self, msgid, opbody):
        _, version, j = parse_tlv(opbody, 0)
        _, dn, j = parse_tlv(opbody, j)
        _, auth, _ = parse_tlv(opbody, j)
        dn_text = _as_text(dn)
        password = _as_text(auth)
        if dn_text == "" and password == "":
            self.bound = True
            self._send(msgid, self._ldap_result(0x61, 0, "", ""))
            return
        # The fixture accepts one fixed service account so the authenticated
        # path can be exercised without carrying a real credential around.
        if dn_text.lower() == "cn=svc_scan,ou=service,dc=corp,dc=local" and password == "fixture":
            self.bound = True
            self._send(msgid, self._ldap_result(0x61, 0, "", ""))
            return
        self._send(msgid, self._ldap_result(0x61, 49, "", "invalid credentials"))

    def _handle_search(self, msgid, opbody):
        _, base, j = parse_tlv(opbody, 0)
        _, scope_raw, j = parse_tlv(opbody, j)
        scope = int.from_bytes(scope_raw, "big")
        _, _deref, j = parse_tlv(opbody, j)
        _, _sizelimit, j = parse_tlv(opbody, j)
        _, _timelimit, j = parse_tlv(opbody, j)
        _, _typesonly, j = parse_tlv(opbody, j)
        filter_node, j = parse_filter(opbody, j)
        _, attrlist, _ = parse_tlv(opbody, j)

        base_text = _as_text(base)
        wanted = []
        k = 0
        while k < len(attrlist):
            _, a, k = parse_tlv(attrlist, k)
            wanted.append(_as_text(a))

        for dn, attrs in ENTRIES:
            if scope == 0:  # base
                if dn_key(dn) != dn_key(base_text):
                    continue
            elif scope == 1:  # one
                if not is_direct_child(dn, base_text):
                    continue
            else:  # subtree
                if not is_descendant(dn, base_text):
                    continue
            if not filter_matches(filter_node, attrs):
                continue
            self._send(msgid, self._entry_message(dn, attrs, wanted))

        self._send(msgid, self._ldap_result(0x65, 0, "", ""))

    # -- encoding ---------------------------------------------------------

    def _ldap_result(self, optag, code, matched, message):
        content = b"".join([ber_enum(code), ber_str(matched), ber_str(message)])
        return tlv(optag, content)

    def _entry_message(self, dn, attrs, wanted):
        selected = {}
        if not wanted:
            selected = {k: list(v) for k, v in attrs.items()}
        else:
            for name in wanted:
                for k, v in attrs.items():
                    if k.lower() == name.lower():
                        selected[k] = list(v)
            # A directory always returns objectClass.
            if "objectclass" not in {k.lower() for k in selected}:
                if "objectClass" in attrs:
                    selected["objectClass"] = list(attrs["objectClass"])
        parts = []
        for name, values in selected.items():
            vals = b"".join(ber_str(v if isinstance(v, bytes) else _as_text(v).encode()) for v in values)
            parts.append(ber_seq(ber_str(name), tlv(0x31, vals)))
        # SearchResultEntry ::= [APPLICATION 4] SEQUENCE { objectName LDAPDN,
        #                                                attributes PartialAttributeList }
        # The application tag replaces the SEQUENCE tag (implicit tagging), so
        # the entry's content is the DN followed by the attribute list — not
        # another SEQUENCE.
        return tlv(0x64, ber_str(dn) + ber_seq(*parts))

    def _send(self, msgid, op):
        message = ber_seq(ber_int(msgid), op)
        try:
            self.request.sendall(message)
        except OSError:
            pass


class LdapServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(port):
    server = LdapServer(("127.0.0.1", port), LdapHandler)
    actual = server.server_address[1]
    print("PORT %d" % actual, flush=True)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server, actual


if __name__ == "__main__":
    requested = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    srv, _ = serve(requested)
    try:
        while True:
            threading.Event().wait(3600)
    except KeyboardInterrupt:
        srv.shutdown()
