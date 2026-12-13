//! Owner identity resolution for reports.
//!
//! Stage 3 reports group data by owner, so a numeric UID or a Windows SID has
//! to become something a person can act on. Resolution is cached by identity
//! because a shared filesystem has far fewer owners than files.
//!
//! The resolver has four layers:
//!
//! - a common [`Owner`] value over Unix UID/GID and Windows SID identities;
//! - system account lookups (the user and group databases on Unix, the OS
//!   account lookup on Windows);
//! - an optional LDAP lookup through an external `ldapsearch` bridge when the
//!   system database does not know an account;
//! - a plain-text team map that turns accounts and groups into departments.
//!
//! Unresolvable owners keep their numeric identity as their display label, so
//! orphaned data stays visible as its own cleanup group.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::Result;

/// One owner identity, as far as this build can resolve it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// Unix UID, or `None` when the snapshot has no numeric ownership (for
    /// example a Windows scan).
    pub uid: Option<u32>,
    /// Unix GID. Kept alongside the UID so a team map can match a group.
    pub gid: Option<u32>,
    /// Windows security identifier, when the snapshot recorded one.
    pub sid: Option<String>,
    /// Login name from the system user database (or LDAP), if it resolves.
    pub name: Option<String>,
    /// Group name resolved from the GID, if available.
    pub group: Option<String>,
    /// Team or department from the team map, if configured.
    pub team: Option<String>,
}

impl Owner {
    pub fn unknown() -> Owner {
        Owner {
            uid: None,
            gid: None,
            sid: None,
            name: None,
            group: None,
            team: None,
        }
    }

    /// Whether the account directory supplied a name.
    pub fn is_resolved(&self) -> bool {
        self.name.is_some()
    }

    /// Stable account label: a name, `sid:<sid>` for an unresolved SID,
    /// `uid:<n>` for an orphaned UID, or `unknown` when no ownership was
    /// recorded.
    pub fn account_label(&self) -> String {
        match (&self.name, &self.sid, self.uid, self.gid) {
            (Some(name), _, _, _) => name.clone(),
            (None, Some(sid), _, _) => format!("sid:{sid}"),
            (None, None, Some(uid), _) => format!("uid:{uid}"),
            (None, None, None, Some(gid)) => format!("gid:{gid}"),
            (None, None, None, None) => "unknown".to_string(),
        }
    }

    /// Display label, prefixed with the team when a team map matched. This is
    /// what a report shows next to a capacity total.
    pub fn label(&self) -> String {
        match &self.team {
            Some(team) => format!("{team}: {}", self.account_label()),
            None => self.account_label(),
        }
    }
}

/// Optional LDAP lookup used when the system account database has no entry.
///
/// This deliberately shells out to `ldapsearch` rather than linking an LDAP
/// library. It is optional, keeps the default build dependency-free, and works
/// with the OpenLDAP client already installed on many hosts. Set
/// `DISKDELTA_LDAPSEARCH` to override the binary name or path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapConfig {
    pub uri: String,
    pub base: String,
}

impl LdapConfig {
    pub fn new(uri: impl Into<String>, base: impl Into<String>) -> LdapConfig {
        LdapConfig {
            uri: uri.into(),
            base: base.into(),
        }
    }
}

/// A plain-text map from accounts and groups to teams or departments.
///
/// One assignment per line, with `#` comments. Keys may be bare account names
/// or typed:
///
/// ```text
/// # A bare key matches a user or group account name.
/// alice = Finance
/// uid:1003 = Finance
/// gid:20 = Engineering
/// sid:S-1-5-21-1-2-3-1004 = Sales
/// name:bob = Engineering
/// group:research = Research
/// * = Unassigned
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TeamMap {
    by_user: HashMap<String, String>,
    by_group: HashMap<String, String>,
    by_uid: HashMap<u32, String>,
    by_gid: HashMap<u32, String>,
    by_sid: HashMap<String, String>,
    default: Option<String>,
}

impl TeamMap {
    pub fn load(path: &Path) -> Result<TeamMap> {
        let text = fs::read_to_string(path)
            .map_err(|err| format!("{}: {err}", path.display()))?;
        TeamMap::parse(&text)
    }

    pub fn parse(text: &str) -> Result<TeamMap> {
        let mut map = TeamMap::default();

        for (index, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }

            let (key, team) = split_assignment(line).ok_or_else(|| {
                format!(
                    "team map line {}: expected 'account = team' (got '{line}')",
                    index + 1
                )
            })?;
            if team.is_empty() {
                return Err(format!("team map line {}: missing team name", index + 1).into());
            }

            map.insert(key, team, index + 1)?;
        }

        Ok(map)
    }

    fn insert(&mut self, key: &str, team: &str, line: usize) -> Result<()> {
        let key = key.trim();
        if key.is_empty() {
            return Err(format!("team map line {line}: missing account or group").into());
        }

        let (kind, value) = match key.split_once(':') {
            Some((kind, value)) => (kind.trim().to_ascii_lowercase(), value.trim()),
            None => {
                let kind = if key == "*" || key.eq_ignore_ascii_case("default") {
                    "default"
                } else if key.parse::<u32>().is_ok() {
                    "uid"
                } else if is_sid(key) {
                    "sid"
                } else {
                    "user"
                };
                (kind.to_string(), key)
            }
        };

        match kind.as_str() {
            "default" | "*" => self.default = Some(team.to_string()),
            "uid" => {
                let uid = value
                    .parse::<u32>()
                    .map_err(|_| format!("team map line {line}: '{value}' is not a UID"))?;
                self.by_uid.insert(uid, team.to_string());
            }
            "gid" => {
                let gid = value
                    .parse::<u32>()
                    .map_err(|_| format!("team map line {line}: '{value}' is not a GID"))?;
                self.by_gid.insert(gid, team.to_string());
            }
            "sid" => {
                self.by_sid.insert(value.to_ascii_uppercase(), team.to_string());
            }
            "name" | "user" | "account" => {
                self.by_user
                    .insert(value.to_ascii_lowercase(), team.to_string());
            }
            "group" => {
                self.by_group
                    .insert(value.to_ascii_lowercase(), team.to_string());
            }
            other => {
                return Err(format!(
                    "team map line {line}: unknown key type '{other}' \
                     (use uid:, gid:, sid:, name:, group:, or a bare account name)"
                )
                .into());
            }
        }

        Ok(())
    }

    /// Resolve the team for one owner. More specific identity keys win:
    /// SID, UID, GID, account name, group name, then the default.
    pub fn team_for(&self, owner: &Owner) -> Option<String> {
        if let Some(sid) = &owner.sid {
            if let Some(team) = self.by_sid.get(&sid.to_ascii_uppercase()) {
                return Some(team.clone());
            }
        }
        if let Some(uid) = owner.uid {
            if let Some(team) = self.by_uid.get(&uid) {
                return Some(team.clone());
            }
        }
        if let Some(gid) = owner.gid {
            if let Some(team) = self.by_gid.get(&gid) {
                return Some(team.clone());
            }
        }
        if let Some(name) = &owner.name {
            if let Some(team) = self.by_user.get(&name.to_ascii_lowercase()) {
                return Some(team.clone());
            }
        }
        if let Some(group) = &owner.group {
            if let Some(team) = self.by_group.get(&group.to_ascii_lowercase()) {
                return Some(team.clone());
            }
        }
        self.default.clone()
    }
}

fn split_assignment(line: &str) -> Option<(&str, &str)> {
    if let Some((key, value)) = line.split_once('=') {
        return Some((key.trim(), value.trim()));
    }
    if let Some((key, value)) = line.split_once(char::is_whitespace) {
        return Some((key.trim(), value.trim()));
    }
    None
}

fn is_sid(value: &str) -> bool {
    value.len() >= 4
        && value
            .get(..4)
            .map_or(false, |prefix| prefix.eq_ignore_ascii_case("S-1-"))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum OwnerKey {
    Unix {
        uid: Option<u32>,
        gid: Option<u32>,
    },
    Sid(String),
    Unknown,
}

/// Resolve each distinct identity once and remember the answer.
#[derive(Debug, Default)]
pub struct OwnerCache {
    owners: HashMap<OwnerKey, Owner>,
    team_map: TeamMap,
    ldap: Option<LdapConfig>,
}

impl OwnerCache {
    pub fn new() -> OwnerCache {
        OwnerCache::default()
    }

    /// Replace the team map. Cached owners are cleared so the new mapping
    /// applies consistently.
    pub fn set_team_map(&mut self, team_map: TeamMap) {
        self.team_map = team_map;
        self.owners.clear();
    }

    /// Enable the optional LDAP fallback. Cached owners are cleared so a
    /// previously unresolved account is retried with the new directory.
    pub fn set_ldap(&mut self, config: LdapConfig) {
        self.ldap = Some(config);
        self.owners.clear();
    }

    /// Resolve a UID without a GID. Kept for callers that only have the UID.
    pub fn resolve(&mut self, uid: Option<u32>) -> &Owner {
        self.resolve_unix(uid, None)
    }

    pub fn resolve_unix(&mut self, uid: Option<u32>, gid: Option<u32>) -> &Owner {
        let key = if uid.is_none() && gid.is_none() {
            OwnerKey::Unknown
        } else {
            OwnerKey::Unix { uid, gid }
        };
        self.resolve_key(key)
    }

    /// Resolve a Windows SID. On Windows the OS account lookup supplies the
    /// name; on other platforms the SID is preserved as an unresolved identity
    /// so imported snapshots still produce stable groups.
    pub fn resolve_sid(&mut self, sid: &str) -> &Owner {
        let sid = sid.trim();
        let key = if sid.is_empty() {
            OwnerKey::Unknown
        } else {
            OwnerKey::Sid(sid.to_string())
        };
        self.resolve_key(key)
    }

    fn resolve_key(&mut self, key: OwnerKey) -> &Owner {
        if !self.owners.contains_key(&key) {
            let mut owner = match &key {
                OwnerKey::Unix { uid, gid } => {
                    let name = uid.and_then(|uid| {
                        lookup_user(uid).or_else(|| {
                            self.ldap
                                .as_ref()
                                .and_then(|config| ldap_lookup_user(config, uid))
                        })
                    });
                    let group = gid.and_then(|gid| {
                        lookup_group(gid).or_else(|| {
                            self.ldap
                                .as_ref()
                                .and_then(|config| ldap_lookup_group(config, gid))
                        })
                    });
                    Owner {
                        uid: *uid,
                        gid: *gid,
                        sid: None,
                        name,
                        group,
                        team: None,
                    }
                }
                OwnerKey::Sid(sid) => Owner {
                    uid: None,
                    gid: None,
                    sid: Some(sid.clone()),
                    name: lookup_sid(sid),
                    group: None,
                    team: None,
                },
                OwnerKey::Unknown => Owner::unknown(),
            };

            owner.team = self.team_map.team_for(&owner);
            self.owners.insert(key.clone(), owner);
        }

        self.owners.get(&key).expect("owner was just inserted")
    }
}

#[cfg(unix)]
fn lookup_user(uid: u32) -> Option<String> {
    use std::ffi::CStr;

    // `getpwuid_r` reports ERANGE when the buffer is too small. Start at 16 KiB
    // (covers ordinary accounts and NSS entries) and grow to a hard cap.
    let mut size = 16 * 1024;
    loop {
        let mut buffer = vec![0 as libc::c_char; size];
        let mut passwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = std::ptr::null_mut();

        let status = unsafe {
            libc::getpwuid_r(
                uid,
                passwd.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };

        if status == libc::ERANGE && size < 1024 * 1024 {
            size *= 2;
            continue;
        }
        if status != 0 || result.is_null() {
            return None;
        }

        let passwd = unsafe { passwd.assume_init() };
        if passwd.pw_name.is_null() {
            return None;
        }
        let name = unsafe { CStr::from_ptr(passwd.pw_name) };
        return name
            .to_str()
            .ok()
            .filter(|name| !name.is_empty())
            .map(str::to_string);
    }
}

#[cfg(not(unix))]
fn lookup_user(_uid: u32) -> Option<String> {
    None
}

#[cfg(unix)]
fn lookup_group(gid: u32) -> Option<String> {
    use std::ffi::CStr;

    let mut size = 16 * 1024;
    loop {
        let mut buffer = vec![0 as libc::c_char; size];
        let mut group = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut result: *mut libc::group = std::ptr::null_mut();

        let status = unsafe {
            libc::getgrgid_r(
                gid,
                group.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };

        if status == libc::ERANGE && size < 1024 * 1024 {
            size *= 2;
            continue;
        }
        if status != 0 || result.is_null() {
            return None;
        }

        let group = unsafe { group.assume_init() };
        if group.gr_name.is_null() {
            return None;
        }
        let name = unsafe { CStr::from_ptr(group.gr_name) };
        return name
            .to_str()
            .ok()
            .filter(|name| !name.is_empty())
            .map(str::to_string);
    }
}

#[cfg(not(unix))]
fn lookup_group(_gid: u32) -> Option<String> {
    None
}

#[cfg(windows)]
mod win32 {
    use std::os::raw::c_void;

    pub type Psid = *mut c_void;

    #[link(name = "advapi32")]
    extern "system" {
        pub fn ConvertStringSidToSidW(string_sid: *const u16, sid: *mut Psid) -> i32;
        pub fn ConvertSidToStringSidW(sid: Psid, string_sid: *mut *mut u16) -> i32;
        pub fn LookupAccountSidW(
            system_name: *const u16,
            sid: Psid,
            name: *mut u16,
            name_len: *mut u32,
            domain_name: *mut u16,
            domain_len: *mut u32,
            sid_type: *mut u32,
        ) -> i32;
        pub fn GetNamedSecurityInfoW(
            object_name: *const u16,
            object_type: i32,
            security_info: u32,
            owner: *mut Psid,
            group: *mut Psid,
            dacl: *mut Psid,
            sacl: *mut Psid,
            security_descriptor: *mut Psid,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn LocalFree(memory: *mut c_void) -> *mut c_void;
    }
}

#[cfg(windows)]
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn from_wide(buffer: &[u16]) -> String {
    let end = buffer
        .iter()
        .position(|&value| value == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

#[cfg(windows)]
fn lookup_sid(sid: &str) -> Option<String> {
    use std::ptr;

    let sid_wide = wide(sid);
    let mut psid: win32::Psid = ptr::null_mut();
    if unsafe { win32::ConvertStringSidToSidW(sid_wide.as_ptr(), &mut psid) } == 0
        || psid.is_null()
    {
        return None;
    }

    let mut name_len: u32 = 0;
    let mut domain_len: u32 = 0;
    let mut sid_type: u32 = 0;

    // The first call fails with ERROR_INSUFFICIENT_BUFFER and reports the
    // required buffer lengths, so allocate exactly once and ask again.
    unsafe {
        win32::LookupAccountSidW(
            ptr::null(),
            psid,
            ptr::null_mut(),
            &mut name_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut sid_type,
        );
    }

    if name_len == 0 {
        unsafe {
            win32::LocalFree(psid);
        }
        return None;
    }

    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len.max(1) as usize];
    let resolved = unsafe {
        win32::LookupAccountSidW(
            ptr::null(),
            psid,
            name.as_mut_ptr(),
            &mut name_len,
            if domain_len == 0 {
                ptr::null_mut()
            } else {
                domain.as_mut_ptr()
            },
            &mut domain_len,
            &mut sid_type,
        )
    };
    unsafe {
        win32::LocalFree(psid);
    }

    if resolved == 0 {
        return None;
    }

    let account = from_wide(&name);
    let domain = from_wide(&domain);
    if account.is_empty() {
        return None;
    }
    if domain.is_empty() {
        Some(account)
    } else {
        Some(format!("{domain}\\{account}"))
    }
}

#[cfg(not(windows))]
fn lookup_sid(_sid: &str) -> Option<String> {
    None
}

/// Read the Windows owner SID for one filesystem entry.
///
/// The scanner stores this next to the numeric Unix identity. The expensive
/// account-name lookup still happens once per distinct SID in [`OwnerCache`],
/// not once per file.
#[cfg(windows)]
pub(crate) fn file_owner_sid(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    const ERROR_SUCCESS: u32 = 0;
    const SE_FILE_OBJECT: i32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut owner: win32::Psid = ptr::null_mut();
    let mut group: win32::Psid = ptr::null_mut();
    let mut dacl: win32::Psid = ptr::null_mut();
    let mut sacl: win32::Psid = ptr::null_mut();
    let mut descriptor: win32::Psid = ptr::null_mut();

    let status = unsafe {
        win32::GetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            &mut group,
            &mut dacl,
            &mut sacl,
            &mut descriptor,
        )
    };

    if status != ERROR_SUCCESS || owner.is_null() {
        if !descriptor.is_null() {
            unsafe {
                win32::LocalFree(descriptor);
            }
        }
        return None;
    }

    let mut string_sid: *mut u16 = ptr::null_mut();
    let converted = unsafe { win32::ConvertSidToStringSidW(owner, &mut string_sid) };
    let result = if converted == 0 || string_sid.is_null() {
        None
    } else {
        let mut length = 0usize;
        while unsafe { *string_sid.add(length) } != 0 {
            length += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(string_sid, length) };
        Some(String::from_utf16_lossy(slice))
    };

    unsafe {
        if !string_sid.is_null() {
            win32::LocalFree(string_sid as win32::Psid);
        }
        win32::LocalFree(descriptor);
    }

    result
}

#[cfg(not(windows))]
pub(crate) fn file_owner_sid(_path: &Path) -> Option<String> {
    None
}

fn ldap_lookup_user(config: &LdapConfig, uid: u32) -> Option<String> {
    ldap_lookup(config, &format!("(uidNumber={uid})"), &["uid", "cn"])
}

fn ldap_lookup_group(config: &LdapConfig, gid: u32) -> Option<String> {
    ldap_lookup(config, &format!("(gidNumber={gid})"), &["cn"])
}

fn ldap_lookup(config: &LdapConfig, filter: &str, attributes: &[&str]) -> Option<String> {
    use std::process::Command;

    let program = std::env::var_os("DISKDELTA_LDAPSEARCH")
        .unwrap_or_else(|| std::ffi::OsString::from("ldapsearch"));
    let output = Command::new(program)
        .arg("-LLL")
        .arg("-x")
        .arg("-H")
        .arg(&config.uri)
        .arg("-b")
        .arg(&config.base)
        .arg(filter)
        .args(attributes)
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let text = String::from_utf8_lossy(&output.stdout);
    ldif_first_value(&text, attributes)
}

/// Return the first requested attribute from the first LDIF entry.
fn ldif_first_value(text: &str, attributes: &[&str]) -> Option<String> {
    let mut values: HashMap<String, String> = HashMap::new();

    for line in text.lines() {
        let line = line.trim_end();
        if line.is_empty() {
            if !values.is_empty() {
                break;
            }
            continue;
        }
        // Comments, the DN line, and folded continuation lines are not values
        // we need for a simple account lookup.
        if line.starts_with('#') || line.starts_with(' ') {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if value.is_empty() || name == "dn" || name == "version" {
            continue;
        }
        values.entry(name).or_insert_with(|| value.to_string());
    }

    attributes.iter().find_map(|attribute| {
        values
            .get(&attribute.to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .cloned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_fall_back_to_uid_then_unknown() {
        let named = Owner {
            uid: Some(1000),
            gid: Some(1000),
            sid: None,
            name: Some("alice".to_string()),
            group: Some("staff".to_string()),
            team: None,
        };
        assert_eq!(named.account_label(), "alice");
        assert_eq!(named.label(), "alice");
        assert!(named.is_resolved());

        let orphan = Owner {
            uid: Some(4242),
            gid: None,
            sid: None,
            name: None,
            group: None,
            team: None,
        };
        assert_eq!(orphan.account_label(), "uid:4242");
        assert_eq!(orphan.label(), "uid:4242");
        assert!(!orphan.is_resolved());

        assert_eq!(Owner::unknown().account_label(), "unknown");
        assert!(!Owner::unknown().is_resolved());
    }

    #[test]
    fn sid_is_a_stable_label_and_team_prefix() {
        let owner = Owner {
            uid: None,
            gid: None,
            sid: Some("S-1-5-21-1-2-3-1004".to_string()),
            name: None,
            group: None,
            team: Some("Finance".to_string()),
        };
        assert_eq!(owner.account_label(), "sid:S-1-5-21-1-2-3-1004");
        assert_eq!(owner.label(), "Finance: sid:S-1-5-21-1-2-3-1004");
    }

    #[test]
    fn cache_returns_one_entry_per_uid() {
        let mut cache = OwnerCache::new();
        let first = cache.resolve(Some(0)).clone();
        let second = cache.resolve(Some(0)).clone();
        assert_eq!(first, second);
        assert_eq!(cache.resolve(None).account_label(), "unknown");
    }

    #[test]
    fn team_map_parses_typed_and_bare_keys() {
        let map = TeamMap::parse(
            "# comment\n\
             alice = Finance\n\
             uid:1000 = Engineering\n\
             gid:20 = Engineering\n\
             group:research = Research\n\
             sid:S-1-5-21-1-2-3-1004 = Sales\n\
             * = Unassigned\n",
        )
        .unwrap();

        let by_name = Owner {
            uid: Some(1001),
            gid: Some(20),
            sid: None,
            name: Some("Alice".to_string()),
            group: Some("research".to_string()),
            team: None,
        };
        // Bare names match case-insensitively, but the UID/GID keys are more
        // specific and win over the account name.
        assert_eq!(map.team_for(&by_name).as_deref(), Some("Engineering"));

        let by_sid = Owner {
            uid: None,
            gid: None,
            sid: Some("s-1-5-21-1-2-3-1004".to_string()),
            name: None,
            group: None,
            team: None,
        };
        assert_eq!(map.team_for(&by_sid).as_deref(), Some("Sales"));

        let fallback = Owner {
            uid: Some(9999),
            gid: Some(9999),
            sid: None,
            name: Some("nobody".to_string()),
            group: None,
            team: None,
        };
        assert_eq!(map.team_for(&fallback).as_deref(), Some("Unassigned"));
    }

    #[test]
    fn team_map_rejects_bad_lines() {
        assert!(TeamMap::parse("alice").is_err());
        assert!(TeamMap::parse("alice =").is_err());
        assert!(TeamMap::parse("uid:not-a-number = Finance").is_err());
        assert!(TeamMap::parse("color:red = Finance").is_err());
    }

    #[test]
    fn cache_applies_team_map_once_per_identity() {
        let mut cache = OwnerCache::new();
        cache.set_team_map(
            TeamMap::parse("uid:1000 = Finance\ngid:20 = Engineering\n").unwrap(),
        );

        let owner = cache.resolve_unix(Some(1000), Some(20)).clone();
        assert_eq!(owner.uid, Some(1000));
        assert_eq!(owner.gid, Some(20));
        assert_eq!(owner.team.as_deref(), Some("Finance"));
    }

    #[test]
    fn ldif_parser_takes_the_first_matching_attribute() {
        let text = "dn: uid=alice,dc=example,dc=com\n\
                    uid: alice\n\
                    cn: Alice Example\n\n\
                    dn: uid=bob,dc=example,dc=com\n\
                    uid: bob\n";
        assert_eq!(
            ldif_first_value(text, &["uid", "cn"]).as_deref(),
            Some("alice")
        );
        assert_eq!(ldif_first_value(text, &["cn"]).as_deref(), Some("Alice Example"));
        assert_eq!(ldif_first_value(text, &["mail"]), None);
    }
}
