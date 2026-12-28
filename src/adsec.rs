//! Windows security-descriptor parsing for Active Directory.
//!
//! Active Directory exposes every object ACL as the binary
//! `nTSecurityDescriptor` attribute. This module parses that structure
//! byte-for-byte, so the least-privilege analysis works from the bytes the
//! directory server actually returned rather than from a heuristic over
//! textual attributes.
//!
//! # Why a byte-level parser
//!
//! The dangerous grants in an AD ACL are the *object-specific* ones:
//! `GenericAll`, `WriteDACL`, `WriteOwner`, `WriteProperty`, and the
//! replication extended rights that make an account able to DCSync the
//! directory. None of those can be read out of a textual attribute, and a
//! textual approximation (`memberOf`, `adminCount`) misses exactly the
//! cases an attacker uses.
//!
//! # References
//!
//! * MS-DTYP §2.4.2.2 — `SID`
//! * MS-DTYP §2.4.2.3 — `SID` in an ACE
//! * MS-DTYP §2.4.3 — `ACL`
//! * MS-DTYP §2.4.4 — `ACE_HEADER` and the ACE variants
//! * MS-DTYP §2.4.6 — `SECURITY_DESCRIPTOR` (relative form)
//! * MS-DTYP §2.4.7 — `SECURITY_DESCRIPTOR_RELATIVE`

use serde::{Deserialize, Serialize};
use std::fmt;

/// The access-mask bits that matter for least-privilege analysis.
///
/// These are the *object-specific* rights Active Directory uses. The generic
/// bits (`GENERIC_ALL` and friends) are mapped onto the specific rights by
/// the directory server before the ACE is evaluated, so an ACE that carries
/// `GENERIC_ALL` is treated as "every right on this object".
pub mod mask {
    /// `DELETE` — 0x00010000 (object-specific standard right).
    pub const DELETE: u32 = 0x0001_0000;
    /// `READ_CONTROL` — 0x00020000 (object-specific standard right).
    ///
    /// This bit is **not** "write property". In the directory's
    /// object-specific mask it means "read the security descriptor", and
    /// almost every DACL grants it to a dozen principals. A parser that
    /// reads it as a write right turns every ordinary read grant into a
    /// finding — which is precisely the kind of phantom the doctrine
    /// forbids.
    pub const READ_CONTROL: u32 = 0x0002_0000;
    /// `WRITE_DAC` — 0x00040000
    pub const WRITE_DAC: u32 = 0x0004_0000;
    /// `WRITE_OWNER` — 0x00080000
    pub const WRITE_OWNER: u32 = 0x0008_0000;
    /// `SELF` — 0x00100000 (the right to read the security descriptor)
    ///
    /// This is `WRITE_DAC | READ_CONTROL` in the directory's own object
    /// rights. It is **not** the same bit as `WRITE_OWNER` — the two
    /// collide only if the constant is written wrongly, and a collision
    /// here would make every `WRITE_OWNER` grant look like a read-only
    /// `SELF` grant and hide the escalation.
    pub const SELF: u32 = 0x0010_0000;

    // ---- property rights -------------------------------------------------
    //
    // MS-ADTS §3.1.1.2.4.3.11 encodes the *property* rights in the low
    // bits of an object ACE's mask. These are the bits that actually
    // express "this principal may change this attribute", and the
    // attribute itself is named by the ACE's object-type GUID. Writing
    // `memberOf` puts a principal in a group; writing the password
    // attribute resets a credential.
    /// `ACCESS_READ_PROPERTY` — 0x00000001
    pub const PROPERTY_READ: u32 = 0x0000_0001;
    /// `ACCESS_WRITE_PROPERTY` — 0x00000002
    pub const PROPERTY_WRITE: u32 = 0x0000_0002;
    /// `ACCESS_CREATE_CHILD` — 0x00000004
    pub const CHILD_CREATE: u32 = 0x0000_0004;
    /// `ACCESS_DELETE_CHILD` — 0x00000008
    pub const CHILD_DELETE: u32 = 0x0000_0008;
    /// `ACCESS_LIST_CHILDREN` — 0x00000010
    pub const CHILD_LIST: u32 = 0x0000_0010;

    /// `GENERIC_ALL` — 0x10000000
    ///
    /// In an AD *object* ACE the same bit means "all rights on the named
    /// object type"; in a plain ACE it means "all rights on the object".
    pub const GENERIC_ALL: u32 = 0x1000_0000;
    /// `GENERIC_EXECUTE` — 0x20000000
    pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
    /// `GENERIC_WRITE` — 0x40000000
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    /// `GENERIC_READ` — 0x80000000
    pub const GENERIC_READ: u32 = 0x8000_0000;

    /// The mask the directory writes for a "full control" ACE:
    /// `DELETE | READ_CONTROL | WRITE_DAC | WRITE_OWNER` plus every
    /// property right.
    pub const FULL_CONTROL: u32 = 0x000f_01ff;
}

/// True when the mask grants full control over the object.
///
/// The signature is the one the directory itself writes, so a grant that
/// matches it is a full-control grant regardless of how it was expressed.
pub fn is_full_control(mask: u32) -> bool {
    mask & mask::FULL_CONTROL == mask::FULL_CONTROL
}

/// True when the mask grants the right to write the named property.
///
/// The directory writes a property-specific ACE with the low write bit
/// (`0x02`), but it also writes `GENERIC_ALL` when the grant covers every
/// right on that property. Both mean "this attribute can be written".
fn grants_property_write(mask: u32) -> bool {
    mask & mask::PROPERTY_WRITE != 0 || mask & mask::GENERIC_ALL != 0
}

/// Security-descriptor control flags.
pub mod control {
    /// `SE_OWNER_DEFAULTED` — 0x0001
    pub const OWNER_DEFAULTED: u16 = 0x0001;
    /// `SE_GROUP_DEFAULTED` — 0x0002
    pub const GROUP_DEFAULTED: u16 = 0x0002;
    /// `SE_DACL_PRESENT` — 0x0004
    pub const DACL_PRESENT: u16 = 0x0004;
    /// `SE_DACL_DEFAULTED` — 0x0010
    pub const DACL_DEFAULTED: u16 = 0x0010;
    /// `SE_SACL_PRESENT` — 0x0100
    pub const SACL_PRESENT: u16 = 0x0100;
    /// `SE_DACL_AUTO_INHERITED` — 0x0400
    pub const DACL_AUTO_INHERITED: u16 = 0x0400;
    /// `SE_DACL_PROTECTED` — 0x1000
    pub const DACL_PROTECTED: u16 = 0x1000;
    /// `SE_SELF_RELATIVE` — 0x8000
    pub const SELF_RELATIVE: u16 = 0x8000;
}

/// The GUIDs of the directory extended rights that grant replication.
///
/// These are the rights whose possession turns a low-privileged account
/// into a domain-controller-equivalent credential harvester (DCSync).
pub mod extended_rights {
    use super::Guid;

    /// `DS-Replication-Get-Changes` — 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2
    pub const GET_CHANGES: Guid = Guid::from_bytes([
        0xaa, 0xf6, 0x31, 0x11, 0x07, 0x9c, 0xd1, 0x11, 0xf7, 0x9f, 0x00, 0xc0, 0x4f, 0xc2, 0xdc,
        0xd2,
    ]);
    /// `DS-Replication-Get-Changes-All` — 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2
    pub const GET_CHANGES_ALL: Guid = Guid::from_bytes([
        0xad, 0xf6, 0x31, 0x11, 0x07, 0x9c, 0xd1, 0x11, 0xf7, 0x9f, 0x00, 0xc0, 0x4f, 0xc2, 0xdc,
        0xd2,
    ]);
    /// `DS-Replication-Set-Secret` — 89e95b76-444d-4c62-991a-0facbeda640c
    ///
    /// The right that lets a principal write the directory's secrets
    /// through replication. It is a replication right, not a read right.
    pub const SET_SECRET: Guid = Guid::from_bytes([
        0x76, 0x5b, 0xe9, 0x89, 0x4d, 0x44, 0x62, 0x4c, 0x99, 0x1a, 0x0f, 0xac, 0xbe, 0xda, 0x64,
        0x0c,
    ]);
    /// `All Extended Rights` — e362a86b-69c1-4d8d-a6a8-f36eb1863f07
    ///
    /// Not a replication right in itself, but on the domain object it
    /// *includes* the replication rights, so a grant of it on that object
    /// is a DCSync path by another name.
    pub const ALL_EXTENDED_RIGHTS: Guid = Guid::from_bytes([
        0x6b, 0xa8, 0x62, 0xe3, 0xc1, 0x69, 0x8d, 0x4d, 0xa6, 0xa8, 0xf3, 0x6e, 0xb1, 0x86, 0x3f,
        0x07,
    ]);
    /// `User-Force-Change-Password` — 00299570-246d-11d0-a768-00aa006e0529
    pub const FORCE_CHANGE_PASSWORD: Guid = Guid::from_bytes([
        0x70, 0x95, 0x29, 0x00, 0x6d, 0x24, 0xd0, 0x11, 0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05,
        0x29,
    ]);
    /// `User-Reset-Password` — 00299573-246d-11d0-a768-00aa006e0529
    pub const RESET_PASSWORD: Guid = Guid::from_bytes([
        0x73, 0x95, 0x29, 0x00, 0x6d, 0x24, 0xd0, 0x11, 0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05,
        0x29,
    ]);

    /// True when this GUID is one of the replication rights.
    pub fn is_replication(g: &Guid) -> bool {
        *g == GET_CHANGES || *g == GET_CHANGES_ALL || *g == SET_SECRET
    }

    /// True when this GUID grants the right to set a user's password.
    ///
    /// These are *control-access* rights: the ACE names the right, and
    /// the mask says the right is granted in full. The writable
    /// `userPassword` **attribute** is a different mechanism and lives in
    /// [`super::property_rights`].
    pub fn is_password(g: &Guid) -> bool {
        *g == FORCE_CHANGE_PASSWORD || *g == RESET_PASSWORD
    }
}

/// The schema GUIDs of the directory attributes whose **write** right is an
/// escalation path on its own.
///
/// A property-specific ACE names the attribute it applies to and carries
/// the write bit in its mask. Writing `memberOf` on a privileged group is
/// a direct path into that group; writing the password attribute resets
/// a credential; writing `servicePrincipalName` turns an account into a
/// Kerberoasting target.
pub mod property_rights {
    use super::{DangerousRight, Guid};

    /// `memberOf` — bf9679c0-0de6-11d0-a285-00aa003049e2
    pub const MEMBER_OF: Guid = Guid::from_bytes([
        0xc0, 0x79, 0x96, 0xbf, 0xe6, 0x0d, 0xd0, 0x11, 0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49,
        0xe2,
    ]);
    /// `servicePrincipalName` — bf967a86-0de6-11d0-a285-00aa003049e2
    pub const SERVICE_PRINCIPAL_NAME: Guid = Guid::from_bytes([
        0x86, 0x7a, 0x96, 0xbf, 0xe6, 0x0d, 0xd0, 0x11, 0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49,
        0xe2,
    ]);
    /// `userPassword` / `unicodePwd` — bf967a0f-0de6-11d0-a285-00aa003049e2
    pub const USER_PASSWORD: Guid = Guid::from_bytes([
        0x0f, 0x7a, 0x96, 0xbf, 0xe6, 0x0d, 0xd0, 0x11, 0xa2, 0x85, 0x00, 0xaa, 0x00, 0x30, 0x49,
        0xe2,
    ]);

    /// The escalation right carried by a property's schema GUID, when the
    /// property is one whose modification escalates.
    pub fn escalation_property(g: &Guid) -> Option<DangerousRight> {
        if *g == MEMBER_OF {
            Some(DangerousRight::WriteMemberOf)
        } else if *g == SERVICE_PRINCIPAL_NAME {
            Some(DangerousRight::WriteServicePrincipalName)
        } else if *g == USER_PASSWORD {
            Some(DangerousRight::WritePassword)
        } else {
            None
        }
    }
}

/// A Windows GUID in its on-the-wire (mixed-endian) representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    /// Build a GUID from its 16 on-the-wire bytes.
    pub const fn from_bytes(b: [u8; 16]) -> Self {
        Guid(b)
    }

    /// Render the GUID in its canonical text form.
    ///
    /// The wire form stores `Data1`, `Data2` and `Data3` little-endian and
    /// `Data4` verbatim, so the text form has to be rebuilt from the
    /// individual fields rather than by slicing the byte array.
    pub fn to_text(&self) -> String {
        let d1 = u32::from_le_bytes([self.0[0], self.0[1], self.0[2], self.0[3]]);
        let d2 = u16::from_le_bytes([self.0[4], self.0[5]]);
        let d3 = u16::from_le_bytes([self.0[6], self.0[7]]);
        let mut s = format!("{:08x}-{:04x}-{:04x}-", d1, d2, d3);
        for b in &self.0[8..10] {
            s.push_str(&format!("{:02x}", b));
        }
        s.push('-');
        for b in &self.0[10..16] {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

/// A Windows security identifier.
///
/// The on-disk form is: a revision byte, a sub-authority-count byte, the
/// 48-bit identifier authority in **big-endian** order, then the
/// sub-authorities as little-endian 32-bit values. The mixed endianness is
/// the classic parsing trap, so it is spelled out in the parser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sid {
    pub revision: u8,
    pub identifier_authority: u64,
    pub sub_authorities: Vec<u32>,
}

impl Sid {
    /// Parse a SID from the start of `bytes`, returning it and its length.
    pub fn parse(bytes: &[u8]) -> Option<(Sid, usize)> {
        if bytes.len() < 8 {
            return None;
        }
        let revision = bytes[0];
        let count = bytes[1] as usize;
        // The identifier authority is 48 bits stored big-endian.
        let mut authority = 0u64;
        for b in &bytes[2..8] {
            authority = (authority << 8) | u64::from(*b);
        }
        let total = 8usize.checked_add(count.checked_mul(4)?)?;
        if bytes.len() < total {
            return None;
        }
        let mut subs = Vec::with_capacity(count);
        for i in 0..count {
            let o = 8 + i * 4;
            subs.push(u32::from_le_bytes([
                bytes[o],
                bytes[o + 1],
                bytes[o + 2],
                bytes[o + 3],
            ]));
        }
        Some((
            Sid {
                revision,
                identifier_authority: authority,
                sub_authorities: subs,
            },
            total,
        ))
    }

    /// The sub-authorities, excluding the identifier authority.
    pub fn sub_authorities(&self) -> &[u32] {
        &self.sub_authorities
    }

    /// True when this SID is `S-1-5-21-<...>-512` (Domain Admins) or any
    /// other RID 512 in the same domain.
    pub fn is_domain_admins(&self) -> bool {
        self.identifier_authority == 5
            && self.sub_authorities.len() >= 3
            && self.sub_authorities[0] == 21
            && self.sub_authorities.last() == Some(&512)
    }

    /// True when this SID is `S-1-5-32-544` (BUILTIN\Administrators).
    pub fn is_builtin_admins(&self) -> bool {
        self.identifier_authority == 5 && self.sub_authorities == [32, 544]
    }

    /// True when this SID is `S-1-1-0` (Everyone).
    ///
    /// The wire form carries one sub-authority with the value `0`
    /// (`S-1-1-0`), but the authority-only form (`S-1-1`) names the same
    /// identity. Accepting both is not leniency — it is the difference
    /// between recognising the most widely granted principal in every
    /// directory ACL and silently missing it.
    pub fn is_everyone(&self) -> bool {
        self.identifier_authority == 1
            && (self.sub_authorities.is_empty() || self.sub_authorities == [0])
    }

    /// True when this SID is `S-1-5-11` (Authenticated Users).
    pub fn is_authenticated_users(&self) -> bool {
        self.identifier_authority == 5 && self.sub_authorities == [11]
    }

    /// True when this SID is `S-1-5-18` (Local System).
    pub fn is_system(&self) -> bool {
        self.identifier_authority == 5 && self.sub_authorities == [18]
    }

    /// True when this SID is `S-1-5-9` (Enterprise Admins).
    pub fn is_enterprise_admins(&self) -> bool {
        self.identifier_authority == 5 && self.sub_authorities == [9]
    }

    /// True when this SID names a built-in or well-known principal.
    ///
    /// A grant to a well-known SID is a grant to *everybody* that matches
    /// the well-known identity, so it has to be reported even though the
    /// directory's own name for it is not in the domain.
    pub fn is_well_known(&self) -> bool {
        self.is_everyone()
            || self.is_authenticated_users()
            || self.is_system()
            || self.is_enterprise_admins()
            || self.is_builtin_admins()
            || self.is_domain_admins()
    }

    /// The relative identifier of a domain-scoped group, when this SID has
    /// the `S-1-5-21-…` shape.
    pub fn domain_rid(&self) -> Option<u32> {
        if self.identifier_authority == 5
            && self.sub_authorities.len() >= 3
            && self.sub_authorities[0] == 21
        {
            self.sub_authorities.last().copied()
        } else {
            None
        }
    }

    /// `Domain Computers` — RID 515.
    pub fn is_domain_computers(&self) -> bool {
        self.domain_rid() == Some(515)
    }

    /// `Domain Controllers` — RID 516.
    ///
    /// This group legitimately holds the replication rights on the domain
    /// object, so a DCSync report that names it is a false positive.
    pub fn is_domain_controllers(&self) -> bool {
        self.domain_rid() == Some(516)
    }

    /// `Schema Admins` — RID 518.
    pub fn is_schema_admins(&self) -> bool {
        self.domain_rid() == Some(518)
    }

    /// True when this SID names a principal that is *supposed* to hold
    /// dangerous rights.
    ///
    /// A grant to `Domain Controllers`, `Domain Admins`, `SYSTEM` or
    /// `Administrators` is the directory working as designed. Reporting it
    /// as an escalation path is exactly the kind of noise the doctrine
    /// forbids — so those grants are filtered out, while every other
    /// grantee (including `Everyone` and `Authenticated Users`) is
    /// reported.
    pub fn is_privileged_grantee(&self) -> bool {
        self.is_builtin_admins()
            || self.is_system()
            || self.is_enterprise_admins()
            || self.is_domain_admins()
            || self.is_domain_controllers()
            || self.is_schema_admins()
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "S-{}", self.revision)?;
        if self.identifier_authority <= u64::from(u32::MAX) {
            write!(f, "-{}", self.identifier_authority)?;
        } else {
            // Windows renders an authority wider than 32 bits as two parts.
            let hi = (self.identifier_authority >> 32) as u32;
            let lo = (self.identifier_authority & 0xffff_ffff) as u32;
            write!(f, "-{}-{}", hi, lo)?;
        }
        for s in &self.sub_authorities {
            write!(f, "-{}", s)?;
        }
        Ok(())
    }
}

/// The ACE types this parser understands.
pub mod ace_type {
    pub const ACCESS_ALLOWED: u8 = 0x00;
    pub const ACCESS_DENIED: u8 = 0x01;
    pub const SYSTEM_AUDIT: u8 = 0x02;
    pub const ACCESS_ALLOWED_OBJECT: u8 = 0x05;
    pub const ACCESS_DENIED_OBJECT: u8 = 0x06;
    pub const SYSTEM_AUDIT_OBJECT: u8 = 0x07;
    pub const ACCESS_ALLOWED_CALLBACK: u8 = 0x08;
    pub const ACCESS_DENIED_CALLBACK: u8 = 0x09;
    pub const SYSTEM_AUDIT_CALLBACK: u8 = 0x0a;
    pub const ACCESS_ALLOWED_CALLBACK_OBJECT: u8 = 0x0b;
    pub const ACCESS_DENIED_CALLBACK_OBJECT: u8 = 0x0c;
    pub const SYSTEM_AUDIT_CALLBACK_OBJECT: u8 = 0x0d;

    /// True for the ACE types that carry the object form (flags + optional
    /// GUIDs before the SID).
    pub fn is_object(t: u8) -> bool {
        matches!(
            t,
            ACCESS_ALLOWED_OBJECT
                | ACCESS_DENIED_OBJECT
                | SYSTEM_AUDIT_OBJECT
                | ACCESS_ALLOWED_CALLBACK_OBJECT
                | ACCESS_DENIED_CALLBACK_OBJECT
                | SYSTEM_AUDIT_CALLBACK_OBJECT
        )
    }

    /// True for the ACE types whose SID lives in a conditional-callback
    /// structure that cannot be resolved from the ACE bytes alone.
    pub fn is_callback_without_sid(t: u8) -> bool {
        matches!(
            t,
            ACCESS_ALLOWED_CALLBACK | ACCESS_DENIED_CALLBACK | SYSTEM_AUDIT_CALLBACK
        )
    }

    /// True for the ACE types that actually *grant* access.
    pub fn is_allow(t: u8) -> bool {
        matches!(
            t,
            ACCESS_ALLOWED
                | ACCESS_ALLOWED_OBJECT
                | ACCESS_ALLOWED_CALLBACK
                | ACCESS_ALLOWED_CALLBACK_OBJECT
        )
    }
}

/// One access-control entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ace {
    pub ace_type: u8,
    pub ace_flags: u8,
    pub ace_size: u16,
    /// The access mask.
    pub mask: u32,
    /// The granted principal. `None` for the callback ACE variants, whose
    /// SID is referenced indirectly and cannot be read from the ACE.
    pub sid: Option<Sid>,
    /// The object type GUID of an object ACE.
    pub object_type: Option<Guid>,
    /// The inherited-object-type GUID of an object ACE.
    pub inherited_object_type: Option<Guid>,
}

impl Ace {
    /// True when this ACE grants access.
    pub fn is_allow(&self) -> bool {
        ace_type::is_allow(self.ace_type)
    }
}

/// An access-control list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acl {
    pub revision: u8,
    /// The ACEs that were parsed successfully.
    pub aces: Vec<Ace>,
    /// The ACE count the header declared. When it is larger than
    /// `aces.len()`, the ACL was truncated or malformed — the difference is
    /// reported rather than hidden.
    pub declared_ace_count: usize,
}

/// A relative security descriptor, as returned by Active Directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityDescriptor {
    pub revision: u8,
    pub control: u16,
    pub owner: Option<Sid>,
    pub group: Option<Sid>,
    /// The discretionary ACL. `None` when the DACL is absent *or* null —
    /// `dacl_is_null` distinguishes the two.
    pub dacl: Option<Acl>,
    /// True when `SE_DACL_PRESENT` is set in the control flags.
    pub dacl_present: bool,
    /// True when the DACL is present but empty/null, which grants everyone
    /// full control of the object.
    pub dacl_is_null: bool,
    pub sacl: Option<Acl>,
}

impl SecurityDescriptor {
    /// True when the descriptor carries no restriction at all.
    ///
    /// Both an absent DACL and a null DACL mean "the directory server does
    /// not restrict access to this object", and both are reportable.
    pub fn is_unrestricted(&self) -> bool {
        !self.dacl_present || self.dacl_is_null
    }
}

/// Why a security descriptor could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdSecError {
    /// The buffer is too short to hold a security-descriptor header.
    TooShort,
    /// The header's revision byte is not 1.
    BadRevision(u8),
    /// The descriptor is not in the self-relative form AD uses.
    NotSelfRelative,
    /// A DACL or SID offset points outside the buffer.
    OffsetOutOfRange(u32),
    /// The ACL header is malformed.
    BadAcl,
}

impl fmt::Display for AdSecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdSecError::TooShort => {
                write!(f, "security descriptor shorter than its 20-byte header")
            }
            AdSecError::BadRevision(r) => {
                write!(f, "unexpected security descriptor revision {}", r)
            }
            AdSecError::NotSelfRelative => write!(f, "security descriptor is not self-relative"),
            AdSecError::OffsetOutOfRange(o) => {
                write!(
                    f,
                    "security descriptor offset {} points outside the buffer",
                    o
                )
            }
            AdSecError::BadAcl => write!(f, "malformed access-control list"),
        }
    }
}

impl std::error::Error for AdSecError {}

const SD_HEADER_LEN: usize = 20;

/// Parse a self-relative Windows security descriptor.
///
/// This is the form Active Directory returns in the
/// `nTSecurityDescriptor` attribute.
pub fn parse_security_descriptor(bytes: &[u8]) -> Result<SecurityDescriptor, AdSecError> {
    if bytes.len() < SD_HEADER_LEN {
        return Err(AdSecError::TooShort);
    }
    let revision = bytes[0];
    if revision != 1 {
        return Err(AdSecError::BadRevision(revision));
    }
    let control = u16::from_le_bytes([bytes[2], bytes[3]]);
    if control & control::SELF_RELATIVE == 0 {
        return Err(AdSecError::NotSelfRelative);
    }
    let owner_off = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let group_off = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let sacl_off = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let dacl_off = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);

    let owner = read_sid(bytes, owner_off)?;
    let group = read_sid(bytes, group_off)?;

    let dacl_present = control & control::DACL_PRESENT != 0;
    let dacl_is_null = dacl_present && dacl_off == 0;
    let dacl = if dacl_present && dacl_off != 0 {
        let start = dacl_off as usize;
        if start >= bytes.len() {
            return Err(AdSecError::OffsetOutOfRange(dacl_off));
        }
        Some(parse_acl(&bytes[start..]).ok_or(AdSecError::BadAcl)?)
    } else {
        None
    };

    let sacl = if control & control::SACL_PRESENT != 0 && sacl_off != 0 {
        let start = sacl_off as usize;
        if start < bytes.len() {
            parse_acl(&bytes[start..])
        } else {
            None
        }
    } else {
        None
    };

    Ok(SecurityDescriptor {
        revision,
        control,
        owner,
        group,
        dacl,
        dacl_present,
        dacl_is_null,
        sacl,
    })
}

fn read_sid(bytes: &[u8], off: u32) -> Result<Option<Sid>, AdSecError> {
    if off == 0 {
        return Ok(None);
    }
    let start = off as usize;
    if start >= bytes.len() {
        return Err(AdSecError::OffsetOutOfRange(off));
    }
    let (sid, _) = Sid::parse(&bytes[start..]).ok_or(AdSecError::OffsetOutOfRange(off))?;
    Ok(Some(sid))
}

/// Parse an ACL structure from the start of `bytes`.
fn parse_acl(bytes: &[u8]) -> Option<Acl> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    let acl_size = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
    if acl_size < 8 || acl_size > bytes.len() {
        return None;
    }
    let declared = u16::from_le_bytes([bytes[4], bytes[5]]) as usize;
    // A declared count is attacker-influenced data; cap it at what the
    // declared ACL size can physically hold.
    let max_aces = (acl_size - 8) / 4;
    let to_parse = declared.min(max_aces);
    let mut aces = Vec::with_capacity(to_parse);
    let mut off = 8usize;
    for _ in 0..to_parse {
        if off + 4 > acl_size {
            break;
        }
        let size = u16::from_le_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
        if size < 8 || off + size > acl_size {
            break;
        }
        match parse_ace(&bytes[off..off + size]) {
            Some(ace) => aces.push(ace),
            None => break,
        }
        off += size;
    }
    Some(Acl {
        revision,
        aces,
        declared_ace_count: declared,
    })
}

/// Parse one ACE from the start of `bytes` (which is exactly `ace_size` long).
fn parse_ace(bytes: &[u8]) -> Option<Ace> {
    if bytes.len() < 8 {
        return None;
    }
    let ace_type = bytes[0];
    let ace_flags = bytes[1];
    let ace_size = u16::from_le_bytes([bytes[2], bytes[3]]);
    if usize::from(ace_size) != bytes.len() || ace_size < 8 {
        return None;
    }
    let mask = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let mut off = 8usize;
    let mut object_type = None;
    let mut inherited_object_type = None;

    if ace_type::is_object(ace_type) {
        if off + 4 > bytes.len() {
            return None;
        }
        let flags =
            u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
        off += 4;
        // ACE_OBJECT_TYPE_PRESENT = 0x1, ACE_INHERITED_OBJECT_TYPE_PRESENT = 0x2
        if flags & 0x1 != 0 {
            if off + 16 > bytes.len() {
                return None;
            }
            let mut g = [0u8; 16];
            g.copy_from_slice(&bytes[off..off + 16]);
            object_type = Some(Guid(g));
            off += 16;
        }
        if flags & 0x2 != 0 {
            if off + 16 > bytes.len() {
                return None;
            }
            let mut g = [0u8; 16];
            g.copy_from_slice(&bytes[off..off + 16]);
            inherited_object_type = Some(Guid(g));
            off += 16;
        }
    }

    let sid = if ace_type::is_callback_without_sid(ace_type) {
        // The SID of a conditional-callback ACE is referenced indirectly
        // and cannot be recovered from the ACE bytes.
        None
    } else {
        let (s, n) = Sid::parse(&bytes[off..])?;
        off += n;
        Some(s)
    };
    let _ = off;

    Some(Ace {
        ace_type,
        ace_flags,
        ace_size,
        mask,
        sid,
        object_type,
        inherited_object_type,
    })
}

/// A right that makes a principal able to escalate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DangerousRight {
    /// Full control of the object — the grant can rewrite the ACL.
    GenericAll,
    /// Every right on a *named* object type the module does not recognise.
    GenericAllObjectType,
    /// The right to rewrite the object's DACL — the grant can grant itself
    /// anything, including `GenericAll`.
    WriteDacl,
    /// The right to take ownership — ownership implies `WriteDACL`.
    WriteOwner,
    /// The right to write the `memberOf` attribute — the grant can put the
    /// principal into a group.
    WriteMemberOf,
    /// The right to write the password attribute — the grant can reset the
    /// credential.
    WritePassword,
    /// The right to write `servicePrincipalName` — the grant can turn the
    /// account into a roasting target.
    WriteServicePrincipalName,
    /// The right to write the object's attributes, with no attribute named.
    ///
    /// A plain (non-object) ACE that carries the object-specific write bit
    /// grants write access to **every** writable attribute of the object —
    /// which on a group means `memberOf`, and on a user means the password
    /// attribute. The attribute is not named by the ACE, so the analysis
    /// layer resolves it from the object's class.
    WriteProperties,
    /// The right to create or delete children.
    DeleteChild,
    /// The generic write right.
    GenericWrite,
    /// The right to replicate directory changes (DCSync read).
    ReplicationGetChanges,
    /// The right to replicate every change in the directory (DCSync read-all).
    ReplicationGetChangesAll,
    /// The right to write replicated changes (DCSync write).
    ReplicationSetSecret,
    /// Every extended right on the object.
    AllExtendedRights,
    /// The right to set the target's password.
    SetPassword,
}

impl DangerousRight {
    /// A stable machine-readable identifier for the right.
    pub fn id(&self) -> &'static str {
        match self {
            DangerousRight::GenericAll => "generic_all",
            DangerousRight::GenericAllObjectType => "generic_all_object_type",
            DangerousRight::WriteDacl => "write_dacl",
            DangerousRight::WriteOwner => "write_owner",
            DangerousRight::WriteMemberOf => "write_memberof",
            DangerousRight::WritePassword => "write_password",
            DangerousRight::WriteServicePrincipalName => "write_serviceprincipalname",
            DangerousRight::WriteProperties => "write_properties",
            DangerousRight::DeleteChild => "delete_child",
            DangerousRight::GenericWrite => "generic_write",
            DangerousRight::ReplicationGetChanges => "dcsync_get_changes",
            DangerousRight::ReplicationGetChangesAll => "dcsync_get_changes_all",
            DangerousRight::ReplicationSetSecret => "dcsync_set_secret",
            DangerousRight::AllExtendedRights => "all_extended_rights",
            DangerousRight::SetPassword => "set_password",
        }
    }

    /// The human-readable name of the right.
    pub fn label(&self) -> &'static str {
        match self {
            DangerousRight::GenericAll => "GenericAll",
            DangerousRight::GenericAllObjectType => "GenericAll (on object type)",
            DangerousRight::WriteDacl => "WriteDACL",
            DangerousRight::WriteOwner => "WriteOwner",
            DangerousRight::WriteMemberOf => "Write access to memberOf",
            DangerousRight::WritePassword => "Write access to the password attribute",
            DangerousRight::WriteServicePrincipalName => "Write access to servicePrincipalName",
            DangerousRight::WriteProperties => "Write access to the object's attributes",
            DangerousRight::DeleteChild => "DeleteChild",
            DangerousRight::GenericWrite => "GenericWrite",
            DangerousRight::ReplicationGetChanges => "DS-Replication-Get-Changes",
            DangerousRight::ReplicationGetChangesAll => "DS-Replication-Get-Changes-All",
            DangerousRight::ReplicationSetSecret => "DS-Replication-Set-Secret",
            DangerousRight::AllExtendedRights => "AllExtendedRights",
            DangerousRight::SetPassword => "SetPassword",
        }
    }

    /// The impact rank of the right — higher means the grant is broader.
    ///
    /// The rank decides which right is reported when a single ACE grants
    /// several. A full-control ACE carries `WRITE_DAC`, `WRITE_OWNER` and
    /// every property right in the same 32 bits; reporting each of them
    /// separately would print the same grant three times and make the
    /// register look larger than the directory actually made it.
    pub fn rank(&self) -> u8 {
        match self {
            DangerousRight::GenericAll => 100,
            DangerousRight::AllExtendedRights => 95,
            DangerousRight::ReplicationGetChangesAll => 90,
            DangerousRight::ReplicationGetChanges => 88,
            DangerousRight::ReplicationSetSecret => 86,
            DangerousRight::WriteDacl => 80,
            DangerousRight::WriteOwner => 78,
            DangerousRight::SetPassword => 76,
            DangerousRight::WriteMemberOf => 74,
            DangerousRight::WritePassword => 72,
            DangerousRight::WriteServicePrincipalName => 70,
            DangerousRight::WriteProperties => 68,
            DangerousRight::GenericAllObjectType => 60,
            DangerousRight::GenericWrite => 50,
            DangerousRight::DeleteChild => 40,
        }
    }

    /// True when the right is one of the replication rights.
    pub fn is_replication(&self) -> bool {
        matches!(
            self,
            DangerousRight::ReplicationGetChanges
                | DangerousRight::ReplicationGetChangesAll
                | DangerousRight::ReplicationSetSecret
        )
    }
}

/// The dangerous rights carried by one ACE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DangerousAce {
    pub right: DangerousRight,
    pub sid: Option<Sid>,
    pub mask: u32,
    pub object_type: Option<Guid>,
    pub ace_type: u8,
}

/// Classify the dangerous rights an ACE grants.
///
/// Only *allow* ACEs grant anything — a deny ACE removes a right, and an
/// audit ACE only records access.
///
/// The two ACE forms carry their meaning differently, and reading them the
/// same way is how a parser ends up with a directory full of phantoms:
///
/// * A **plain** ACE carries the object-specific mask directly. Its low
///   bits are the property rights, and its high bits are the standard
///   rights. `0x00020000` is `READ_CONTROL` — "read the security
///   descriptor" — which almost every DACL grants to a dozen principals.
///   Treating it as a write right turns every ordinary read grant into a
///   finding.
/// * An **object** ACE names what it grants in its object-type GUID: a
///   *property* schema GUID (`memberOf`, `userPassword`,
///   `servicePrincipalName`) names an attribute, and a *control-access*
///   right GUID names an extended right. The directory writes those ACEs
///   with a `READ_CONTROL`-style mask, **not** with the `GENERIC_ALL` bit
///   — so a parser that demands `GENERIC_ALL` before honouring a named
///   right misses the actual DCSync grant in the wild.
pub fn classify_ace(ace: &Ace) -> Vec<DangerousRight> {
    let mut out = Vec::new();
    if !ace.is_allow() {
        return out;
    }

    // ---- standard rights (both forms) -------------------------------------
    if ace.mask & mask::WRITE_DAC != 0 {
        out.push(DangerousRight::WriteDacl);
    }
    if ace.mask & mask::WRITE_OWNER != 0 {
        out.push(DangerousRight::WriteOwner);
    }
    if ace.mask & mask::CHILD_DELETE != 0 {
        out.push(DangerousRight::DeleteChild);
    }
    if ace.mask & mask::GENERIC_WRITE != 0 {
        out.push(DangerousRight::GenericWrite);
    }

    match ace.object_type {
        // ---- object ACE: the GUID names what is granted --------------------
        Some(g) => {
            if let Some(property) = property_rights::escalation_property(&g) {
                // A property-specific ACE grants the attribute's rights in
                // its low bits; `GENERIC_ALL` on the same attribute means
                // "every right on this attribute".
                if grants_property_write(ace.mask) {
                    out.push(property);
                }
            } else if extended_rights::is_replication(&g) {
                let right = if g == extended_rights::GET_CHANGES {
                    DangerousRight::ReplicationGetChanges
                } else if g == extended_rights::GET_CHANGES_ALL {
                    DangerousRight::ReplicationGetChangesAll
                } else {
                    DangerousRight::ReplicationSetSecret
                };
                out.push(right);
            } else if extended_rights::is_password(&g) {
                out.push(DangerousRight::SetPassword);
            } else if g == extended_rights::ALL_EXTENDED_RIGHTS {
                out.push(DangerousRight::AllExtendedRights);
            } else if ace.mask & mask::GENERIC_ALL != 0 {
                // The ACE names an object type the module does not
                // recognise, and grants every right on it.
                out.push(DangerousRight::GenericAllObjectType);
            }
        }
        // ---- plain ACE: the mask is the whole story ------------------------
        None => {
            if ace.mask & mask::GENERIC_ALL != 0 {
                out.push(DangerousRight::GenericAll);
            } else if grants_property_write(ace.mask) {
                // Write access to the object's attributes, with no attribute
                // named. The analysis layer resolves what that means from
                // the object's class (a group, a user, a computer).
                out.push(DangerousRight::WriteProperties);
            }
        }
    }
    out
}

/// Every dangerous grant in a descriptor.
pub fn dangerous_aces(sd: &SecurityDescriptor) -> Vec<DangerousAce> {
    let mut out = Vec::new();
    let Some(acl) = &sd.dacl else {
        return out;
    };
    for ace in &acl.aces {
        for right in classify_ace(ace) {
            out.push(DangerousAce {
                right,
                sid: ace.sid.clone(),
                mask: ace.mask,
                object_type: ace.object_type,
                ace_type: ace.ace_type,
            });
        }
    }
    out
}

/// Render an ACE's access mask the way Windows does, so the evidence string
/// is readable and checkable by the operator.
pub fn describe_mask(mask: u32) -> String {
    let mut parts = Vec::new();
    let named: &[(u32, &str)] = &[
        (mask::GENERIC_ALL, "GENERIC_ALL"),
        (mask::GENERIC_EXECUTE, "GENERIC_EXECUTE"),
        (mask::GENERIC_WRITE, "GENERIC_WRITE"),
        (mask::GENERIC_READ, "GENERIC_READ"),
        (mask::WRITE_DAC, "WRITE_DAC"),
        (mask::WRITE_OWNER, "WRITE_OWNER"),
        (mask::READ_CONTROL, "READ_CONTROL"),
        (mask::DELETE, "DELETE"),
        (mask::SELF, "SELF"),
        (mask::PROPERTY_READ, "READ_PROPERTY"),
        (mask::PROPERTY_WRITE, "WRITE_PROPERTY"),
        (mask::CHILD_CREATE, "CREATE_CHILD"),
        (mask::CHILD_DELETE, "DELETE_CHILD"),
        (mask::CHILD_LIST, "LIST_CHILDREN"),
    ];
    let mut seen = std::collections::HashSet::new();
    for (bit, name) in named {
        if mask & bit != 0 && seen.insert(*name) {
            parts.push((*name).to_string());
        }
    }
    if parts.is_empty() {
        format!("0x{:08x}", mask)
    } else {
        format!("0x{:08x} ({})", mask, parts.join("|"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a SID's wire bytes.
    fn sid_bytes(revision: u8, authority: u64, subs: &[u32]) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(revision);
        b.push(subs.len() as u8);
        for i in (0..6).rev() {
            b.push(((authority >> (8 * i)) & 0xff) as u8);
        }
        for s in subs {
            b.extend_from_slice(&s.to_le_bytes());
        }
        b
    }

    /// Build a non-object ACCESS_ALLOWED ACE.
    fn allow_ace(mask: u32, sid: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(ace_type::ACCESS_ALLOWED);
        b.push(0x00); // flags
        let size = 8 + sid.len();
        b.extend_from_slice(&(size as u16).to_le_bytes());
        b.extend_from_slice(&mask.to_le_bytes());
        b.extend_from_slice(sid);
        b
    }

    /// Build an object ACCESS_ALLOWED ACE with one object-type GUID.
    fn allow_object_ace(mask: u32, guid: Guid, sid: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.push(ace_type::ACCESS_ALLOWED_OBJECT);
        b.push(0x00);
        let size = 12 + 16 + sid.len();
        b.extend_from_slice(&(size as u16).to_le_bytes());
        b.extend_from_slice(&mask.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes()); // ACE_OBJECT_TYPE_PRESENT
        b.extend_from_slice(&guid.0);
        b.extend_from_slice(sid);
        b
    }

    /// Assemble a self-relative security descriptor from an ACL body.
    ///
    /// The control flags carry `SE_DACL_PRESENT` as well as
    /// `SE_SELF_RELATIVE`: the directory sets the present bit on every
    /// descriptor it writes, and a descriptor without it is *unrestricted*
    /// — which is a different case entirely and is exercised by its own
    /// test.
    fn build_sd(aces: &[Vec<u8>], owner: Option<&[u8]>) -> Vec<u8> {
        let mut acl = Vec::new();
        acl.push(2u8); // AclRevision
        acl.push(0u8); // Sbz1
        let mut body = Vec::new();
        for a in aces {
            body.extend_from_slice(a);
        }
        let acl_size = 8 + body.len();
        acl.extend_from_slice(&(acl_size as u16).to_le_bytes());
        acl.extend_from_slice(&(aces.len() as u16).to_le_bytes());
        acl.extend_from_slice(&0u16.to_le_bytes()); // Sbz2
        acl.extend_from_slice(&body);

        let mut sd = Vec::new();
        sd.push(1u8); // Revision
        sd.push(0u8); // Sbz1
        sd.extend_from_slice(&(control::SELF_RELATIVE | control::DACL_PRESENT).to_le_bytes());
        sd.extend_from_slice(&0u32.to_le_bytes()); // owner offset, patched below
        sd.extend_from_slice(&0u32.to_le_bytes()); // group offset
        sd.extend_from_slice(&0u32.to_le_bytes()); // sacl offset
        sd.extend_from_slice(&0u32.to_le_bytes()); // dacl offset

        let mut offset = SD_HEADER_LEN as u32;
        if let Some(o) = owner {
            sd[4..8].copy_from_slice(&offset.to_le_bytes());
            sd.extend_from_slice(o);
            offset += o.len() as u32;
        }
        sd[16..20].copy_from_slice(&offset.to_le_bytes());
        sd.extend_from_slice(&acl);
        sd
    }

    #[test]
    fn parses_sid_with_mixed_endian_authority() {
        // S-1-5-21-1000-1001-1002
        let raw = sid_bytes(1, 5, &[21, 1000, 1001, 1002]);
        let (sid, len) = Sid::parse(&raw).expect("parse");
        assert_eq!(len, raw.len());
        assert_eq!(sid.revision, 1);
        assert_eq!(sid.identifier_authority, 5);
        assert_eq!(sid.sub_authorities, vec![21, 1000, 1001, 1002]);
        assert_eq!(sid.to_string(), "S-1-5-21-1000-1001-1002");
    }

    #[test]
    fn parses_builtin_admin_sid() {
        // S-1-5-32-544
        let raw = sid_bytes(1, 5, &[32, 544]);
        let (sid, _) = Sid::parse(&raw).expect("parse");
        assert!(sid.is_builtin_admins());
        assert_eq!(sid.to_string(), "S-1-5-32-544");
    }

    #[test]
    fn parses_everyone_sid() {
        // The wire form of the Everyone SID is S-1-1-0: one sub-authority
        // with the value zero.
        let raw = sid_bytes(1, 1, &[0]);
        let (sid, _) = Sid::parse(&raw).expect("parse");
        assert!(sid.is_everyone());
        assert_eq!(sid.to_string(), "S-1-1-0");
    }

    #[test]
    fn rejects_truncated_sid() {
        assert!(Sid::parse(&[1, 2, 0, 0, 0, 0, 0, 5, 0, 0]).is_none());
        assert!(Sid::parse(&[1, 2]).is_none());
    }

    #[test]
    fn parses_generic_all_ace() {
        let sid = sid_bytes(1, 5, &[21, 1, 2, 3, 1000]);
        let ace = allow_ace(mask::GENERIC_ALL, &sid);
        let sd_bytes = build_sd(&[ace], Some(&sid));
        let sd = parse_security_descriptor(&sd_bytes).expect("sd");
        assert!(sd.dacl_present);
        assert!(!sd.dacl_is_null);
        let acl = sd.dacl.as_ref().expect("dacl");
        assert_eq!(acl.aces.len(), 1);
        assert_eq!(acl.declared_ace_count, 1);
        assert_eq!(acl.aces[0].mask, mask::GENERIC_ALL);
        assert_eq!(
            acl.aces[0].sid.as_ref().expect("sid").to_string(),
            "S-1-5-21-1-2-3-1000"
        );
        let danger = dangerous_aces(&sd);
        assert_eq!(danger.len(), 1);
        assert_eq!(danger[0].right, DangerousRight::GenericAll);
    }

    #[test]
    fn parses_write_dacl_ace() {
        let sid = sid_bytes(1, 5, &[21, 1, 2, 3, 1000]);
        let ace = allow_ace(mask::WRITE_DAC, &sid);
        let sd = parse_security_descriptor(&build_sd(&[ace], None)).expect("sd");
        let danger = dangerous_aces(&sd);
        assert_eq!(danger.len(), 1);
        assert_eq!(danger[0].right, DangerousRight::WriteDacl);
    }

    #[test]
    fn parses_dcsync_object_ace() {
        let sid = sid_bytes(1, 5, &[21, 1, 2, 3, 1000]);
        let ace = allow_object_ace(mask::GENERIC_ALL, extended_rights::GET_CHANGES_ALL, &sid);
        let sd = parse_security_descriptor(&build_sd(&[ace], None)).expect("sd");
        let danger = dangerous_aces(&sd);
        assert_eq!(danger.len(), 1);
        assert_eq!(danger[0].right, DangerousRight::ReplicationGetChangesAll);
        assert_eq!(
            danger[0].object_type.expect("guid"),
            extended_rights::GET_CHANGES_ALL
        );
    }

    #[test]
    fn object_ace_generic_all_on_unknown_object_type_is_not_generic_all() {
        let sid = sid_bytes(1, 5, &[21, 1, 2, 3, 1000]);
        // An object ACE with an unrelated object type and the 0x10000000 bit
        // means "every right on this named object type" — not GenericAll on
        // the object, and not "all extended rights".
        let other = Guid::from_bytes([
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ]);
        let ace = allow_object_ace(mask::GENERIC_ALL, other, &sid);
        let sd = parse_security_descriptor(&build_sd(&[ace], None)).expect("sd");
        let danger = dangerous_aces(&sd);
        assert_eq!(danger.len(), 1);
        assert_eq!(danger[0].right, DangerousRight::GenericAllObjectType);
    }

    #[test]
    fn all_extended_rights_guid_is_recognised_by_name() {
        let sid = sid_bytes(1, 5, &[21, 1, 2, 3, 1000]);
        let ace = allow_object_ace(
            mask::READ_CONTROL,
            extended_rights::ALL_EXTENDED_RIGHTS,
            &sid,
        );
        let sd = parse_security_descriptor(&build_sd(&[ace], None)).expect("sd");
        let danger = dangerous_aces(&sd);
        assert_eq!(danger.len(), 1);
        assert_eq!(danger[0].right, DangerousRight::AllExtendedRights);
    }

    #[test]
    fn dcsync_ace_with_read_control_mask_is_still_recognised() {
        // This is the shape the directory actually writes: a control-access
        // ACE naming the replication right, with a READ_CONTROL-style mask
        // and no GENERIC_ALL bit anywhere. A parser that demands
        // GENERIC_ALL before honouring the named right misses every real
        // DCSync grant.
        let sid = sid_bytes(1, 5, &[21, 1, 2, 3, 1103]);
        let ace = allow_object_ace(mask::READ_CONTROL, extended_rights::GET_CHANGES, &sid);
        let sd = parse_security_descriptor(&build_sd(&[ace], None)).expect("sd");
        let danger = dangerous_aces(&sd);
        assert_eq!(danger.len(), 1);
        assert_eq!(danger[0].right, DangerousRight::ReplicationGetChanges);
    }

    #[test]
    fn property_specific_ace_grants_only_the_named_attribute() {
        let sid = sid_bytes(1, 5, &[21, 1, 2, 3, 1000]);
        let ace = allow_object_ace(mask::PROPERTY_WRITE, property_rights::MEMBER_OF, &sid);
        let sd = parse_security_descriptor(&build_sd(&[ace], None)).expect("sd");
        let danger = dangerous_aces(&sd);
        assert_eq!(danger.len(), 1);
        assert_eq!(danger[0].right, DangerousRight::WriteMemberOf);
    }

    #[test]
    fn read_control_grant_is_not_an_escalation() {
        // READ_CONTROL is "read the security descriptor". Almost every DACL
        // grants it, so reading it as a write right turns the whole
        // directory into a finding.
        let sid = sid_bytes(1, 5, &[21, 1, 2, 3, 1000]);
        let ace = allow_ace(mask::READ_CONTROL, &sid);
        let sd = parse_security_descriptor(&build_sd(&[ace], None)).expect("sd");
        assert!(dangerous_aces(&sd).is_empty());
    }

    #[test]
    fn denied_ace_grants_nothing() {
        let sid = sid_bytes(1, 5, &[21, 1, 2, 3, 1000]);
        let mut ace = allow_ace(mask::GENERIC_ALL, &sid);
        ace[0] = ace_type::ACCESS_DENIED;
        let sd = parse_security_descriptor(&build_sd(&[ace], None)).expect("sd");
        assert!(dangerous_aces(&sd).is_empty());
    }

    #[test]
    fn null_dacl_is_unrestricted() {
        // DACL_PRESENT with a zero DACL offset.
        let mut sd = build_sd(&[], None);
        sd[2..4].copy_from_slice(&(control::SELF_RELATIVE | control::DACL_PRESENT).to_le_bytes());
        sd[16..20].copy_from_slice(&0u32.to_le_bytes());
        let parsed = parse_security_descriptor(&sd).expect("sd");
        assert!(parsed.dacl_present);
        assert!(parsed.dacl_is_null);
        assert!(parsed.is_unrestricted());
    }

    #[test]
    fn absent_dacl_is_unrestricted() {
        let mut sd = build_sd(&[], None);
        sd[2..4].copy_from_slice(&control::SELF_RELATIVE.to_le_bytes());
        sd[16..20].copy_from_slice(&0u32.to_le_bytes());
        let parsed = parse_security_descriptor(&sd).expect("sd");
        assert!(!parsed.dacl_present);
        assert!(parsed.is_unrestricted());
    }

    #[test]
    fn rejects_non_self_relative() {
        let mut sd = build_sd(&[], None);
        sd[2..4].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            parse_security_descriptor(&sd).unwrap_err(),
            AdSecError::NotSelfRelative
        );
    }

    #[test]
    fn rejects_bad_revision() {
        let mut sd = build_sd(&[], None);
        sd[0] = 2;
        assert_eq!(
            parse_security_descriptor(&sd).unwrap_err(),
            AdSecError::BadRevision(2)
        );
    }

    #[test]
    fn rejects_short_buffer() {
        assert_eq!(
            parse_security_descriptor(&[1, 0, 0]).unwrap_err(),
            AdSecError::TooShort
        );
    }

    #[test]
    fn guid_text_form_round_trips_mixed_endian() {
        // 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2
        assert_eq!(
            extended_rights::GET_CHANGES_ALL.to_text(),
            "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
        );
        assert_eq!(
            extended_rights::GET_CHANGES.to_text(),
            "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
        );
        assert_eq!(
            extended_rights::ALL_EXTENDED_RIGHTS.to_text(),
            "e362a86b-69c1-4d8d-a6a8-f36eb1863f07"
        );
        assert_eq!(
            extended_rights::SET_SECRET.to_text(),
            "89e95b76-444d-4c62-991a-0facbeda640c"
        );
        assert_eq!(
            extended_rights::FORCE_CHANGE_PASSWORD.to_text(),
            "00299570-246d-11d0-a768-00aa006e0529"
        );
    }

    #[test]
    fn owner_is_read_from_the_relative_descriptor() {
        let owner = sid_bytes(1, 5, &[21, 1, 2, 3, 1000]);
        let sd = parse_security_descriptor(&build_sd(&[], Some(&owner))).expect("sd");
        assert_eq!(sd.owner.expect("owner").to_string(), "S-1-5-21-1-2-3-1000");
    }

    #[test]
    fn describe_mask_names_the_rights() {
        let d = describe_mask(mask::GENERIC_ALL | mask::WRITE_DAC);
        assert!(d.contains("GENERIC_ALL"));
        assert!(d.contains("WRITE_DAC"));
    }
}
