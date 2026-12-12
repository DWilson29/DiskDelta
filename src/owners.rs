//! Owner identity resolution for reports.
//!
//! Stage 3 reports group data by owner, so a numeric UID has to become
//! something a person can act on. Resolution is cached by UID because a shared
//! filesystem has far fewer owners than files. This is intentionally the small
//! foundation for the roadmap's fuller owner resolver: Windows SIDs, LDAP, and
//! team mapping are separate additions.

use std::collections::HashMap;

/// One owner identity, as far as this build can resolve it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    /// Unix UID, or `None` when the snapshot has no numeric ownership (for
    /// example a Windows scan).
    pub uid: Option<u32>,
    /// Login name from the system user database, if the UID resolves.
    pub name: Option<String>,
}

impl Owner {
    pub fn unknown() -> Owner {
        Owner {
            uid: None,
            name: None,
        }
    }

    /// Whether the system user database supplied a name.
    pub fn is_resolved(&self) -> bool {
        self.name.is_some()
    }

    /// Stable display label: a name, `uid:<n>` for an orphaned UID, or
    /// `unknown` when no ownership was recorded.
    pub fn label(&self) -> String {
        match (&self.name, self.uid) {
            (Some(name), _) => name.clone(),
            (None, Some(uid)) => format!("uid:{uid}"),
            (None, None) => "unknown".to_string(),
        }
    }
}

/// Resolve each distinct UID once and remember the answer.
#[derive(Debug, Default)]
pub struct OwnerCache {
    owners: HashMap<Option<u32>, Owner>,
}

impl OwnerCache {
    pub fn new() -> OwnerCache {
        OwnerCache::default()
    }

    pub fn resolve(&mut self, uid: Option<u32>) -> &Owner {
        self.owners.entry(uid).or_insert_with(|| match uid {
            Some(uid) => Owner {
                uid: Some(uid),
                name: lookup_uid(uid),
            },
            None => Owner::unknown(),
        })
    }
}

#[cfg(unix)]
fn lookup_uid(uid: u32) -> Option<String> {
    use std::ffi::CStr;

    // `getpwuid_r` tells us when the buffer is too small with ERANGE; a 16 KiB
    // buffer comfortably covers ordinary accounts and NSS entries.
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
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

    if status != 0 || result.is_null() {
        return None;
    }

    let passwd = unsafe { passwd.assume_init() };
    if passwd.pw_name.is_null() {
        return None;
    }
    let name = unsafe { CStr::from_ptr(passwd.pw_name) };
    name.to_str()
        .ok()
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

#[cfg(not(unix))]
fn lookup_uid(_uid: u32) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_fall_back_to_uid_then_unknown() {
        let named = Owner {
            uid: Some(1000),
            name: Some("alice".to_string()),
        };
        assert_eq!(named.label(), "alice");
        assert!(named.is_resolved());

        let orphan = Owner {
            uid: Some(4242),
            name: None,
        };
        assert_eq!(orphan.label(), "uid:4242");
        assert!(!orphan.is_resolved());

        assert_eq!(Owner::unknown().label(), "unknown");
        assert!(!Owner::unknown().is_resolved());
    }

    #[test]
    fn cache_returns_one_entry_per_uid() {
        let mut cache = OwnerCache::new();
        let first = cache.resolve(Some(0)).clone();
        let second = cache.resolve(Some(0)).clone();
        assert_eq!(first, second);
        assert_eq!(cache.resolve(None).label(), "unknown");
    }
}
