//! Access policy: AnyDesk-style per-connection approval and an ID allowlist.
//!
//! When `require_approval` is on, a viewer that is not on the allowlist must wait
//! for someone at the host to approve the session (the host UI polls
//! `/api/access/pending` and posts a decision back).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessPolicy {
    /// Ask the host before letting an unknown viewer in.
    #[serde(default)]
    pub require_approval: bool,
    /// Viewer IDs (e.g. "Web-123-456-789" or a browser label) that skip approval.
    #[serde(default)]
    pub allowed_ids: Vec<String>,
}

impl Default for AccessPolicy {
    fn default() -> Self {
        // AnyDesk-style: ask before letting an unknown viewer in.
        Self {
            require_approval: true,
            allowed_ids: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PendingRequest {
    pub id: String,
    pub viewer: String,
    pub access: String,
    pub ip: String,
    pub created: Instant,
    /// `None` while undecided, `Some(true)` approved, `Some(false)` denied.
    pub decision: Option<bool>,
    /// Access level the host granted (full/view/file/terminal); `None` = keep the
    /// level the viewer asked for.
    pub granted: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingView {
    pub id: String,
    pub viewer: String,
    pub access: String,
    pub ip: String,
    pub age_secs: u64,
}

pub struct AccessState {
    file: Option<PathBuf>,
    policy: Mutex<AccessPolicy>,
    pending: Mutex<HashMap<String, PendingRequest>>,
}

/// How long a viewer may wait for an approval before the request expires.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);

impl AccessState {
    pub fn new() -> Self {
        let file = std::env::var("HOME")
            .map(|h| PathBuf::from(h).join(".config/hyperdesk/access_policy.json"))
            .ok();
        let policy = file
            .as_ref()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<AccessPolicy>(&s).ok())
            .unwrap_or_default();
        Self {
            file,
            policy: Mutex::new(policy),
            pending: Mutex::new(HashMap::new()),
        }
    }

    fn persist(&self) {
        let Some(ref path) = self.file else { return };
        if let Ok(p) = self.policy.lock() {
            if let Ok(json) = serde_json::to_string_pretty(&*p) {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(path, json);
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
        }
    }

    pub fn policy(&self) -> AccessPolicy {
        self.policy
            .lock()
            .map(|p| p.clone())
            .unwrap_or_default()
    }

    pub fn set_require_approval(&self, on: bool) {
        if let Ok(mut p) = self.policy.lock() {
            p.require_approval = on;
        }
        self.persist();
    }

    /// Normalise a viewer identity so "Web-123" and "123" match.
    fn norm(id: &str) -> String {
        id.trim()
            .trim_start_matches("Web-")
            .trim()
            .to_ascii_lowercase()
    }

    pub fn is_allowed(&self, viewer: &str) -> bool {
        let v = Self::norm(viewer);
        if v.is_empty() {
            return false;
        }
        self.policy()
            .allowed_ids
            .iter()
            .any(|a| Self::norm(a) == v)
    }

    pub fn add_allowed(&self, viewer: &str) -> bool {
        let raw = viewer.trim();
        if raw.is_empty() {
            return false;
        }
        if let Ok(mut p) = self.policy.lock() {
            if !p.allowed_ids.iter().any(|a| Self::norm(a) == Self::norm(raw)) {
                p.allowed_ids.push(raw.to_string());
            }
        }
        self.persist();
        true
    }

    pub fn remove_allowed(&self, viewer: &str) -> bool {
        let v = Self::norm(viewer);
        let mut removed = false;
        if let Ok(mut p) = self.policy.lock() {
            let before = p.allowed_ids.len();
            p.allowed_ids.retain(|a| Self::norm(a) != v);
            removed = p.allowed_ids.len() != before;
        }
        self.persist();
        removed
    }

    /// Register a viewer that is waiting for the host's decision.
    pub fn create_pending(&self, viewer: &str, access: &str, ip: &str) -> PendingRequest {
        let id = crate::rdp::random_hex(8);
        let req = PendingRequest {
            id: id.clone(),
            viewer: viewer.to_string(),
            access: access.to_string(),
            ip: ip.to_string(),
            created: Instant::now(),
            decision: None,
            granted: None,
        };
        if let Ok(mut map) = self.pending.lock() {
            map.retain(|_, p| p.created.elapsed() < APPROVAL_TIMEOUT);
            map.insert(id, req.clone());
        }
        req
    }

    pub fn list_pending(&self) -> Vec<PendingView> {
        let mut out = Vec::new();
        if let Ok(map) = self.pending.lock() {
            for p in map.values() {
                if p.decision.is_none() && p.created.elapsed() < APPROVAL_TIMEOUT {
                    out.push(PendingView {
                        id: p.id.clone(),
                        viewer: p.viewer.clone(),
                        access: p.access.clone(),
                        ip: p.ip.clone(),
                        age_secs: p.created.elapsed().as_secs(),
                    });
                }
            }
        }
        out.sort_by(|a, b| a.age_secs.cmp(&b.age_secs));
        out
    }

    /// Resolve a pending request. Returns the viewer identity when found.
    pub fn decide(&self, id: &str, approve: bool, remember: bool) -> Option<PendingRequest> {
        self.decide_with(id, approve, remember, None)
    }

    /// Resolve a pending request, optionally overriding the access level the host
    /// grants (e.g. the viewer asked for full access but the host picks "view").
    pub fn decide_with(
        &self,
        id: &str,
        approve: bool,
        remember: bool,
        access: Option<&str>,
    ) -> Option<PendingRequest> {
        let mut found = None;
        if let Ok(mut map) = self.pending.lock() {
            if let Some(p) = map.get_mut(id) {
                p.decision = Some(approve);
                p.granted = access.map(|a| a.trim().to_ascii_lowercase());
                found = Some(p.clone());
            }
        }
        if approve && remember {
            if let Some(ref p) = found {
                self.add_allowed(&p.viewer);
            }
        }
        found
    }

    /// Non-blocking poll used by the WebSocket task.
    /// `Some(None)` = undecided/timeout entry consumed; `Some(Some(decision))` = decision.
    pub fn poll_decision(&self, id: &str) -> Option<Option<bool>> {
        let mut out = None;
        if let Ok(mut map) = self.pending.lock() {
            if let Some(p) = map.get(id) {
                if p.decision.is_some() || p.created.elapsed() >= APPROVAL_TIMEOUT {
                    out = Some(p.decision);
                    map.remove(id);
                }
            }
        }
        out
    }

    /// Like `poll_decision`, but also returns the access level the host picked.
    pub fn poll_decision_full(&self, id: &str) -> Option<Option<(bool, Option<String>)>> {
        let mut out = None;
        if let Ok(mut map) = self.pending.lock() {
            if let Some(p) = map.get(id) {
                if p.decision.is_some() || p.created.elapsed() >= APPROVAL_TIMEOUT {
                    out = Some(p.decision.map(|d| (d, p.granted.clone())));
                    map.remove(id);
                }
            }
        }
        out
    }

    /// True while the request exists and nobody has decided yet.
    pub fn has_undecided(&self, id: &str) -> bool {
        self.pending
            .lock()
            .map(|m| m.get(id).map(|p| p.decision.is_none()).unwrap_or(false))
            .unwrap_or(false)
    }

    pub fn forget(&self, id: &str) {
        if let Ok(mut map) = self.pending.lock() {
            map.remove(id);
        }
    }
}
