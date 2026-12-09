// BOOT executor — security core.
//
// Zero dependencies by design: no crates.io supply chain inside the trust
// boundary. SHA-256 and HMAC-SHA256 are implemented below (~120 lines) rather
// than pulled in, so the audit surface is this file and nothing else.
//
// This file is the authority. `executor/reference/executor_ref.py` mirrors it
// and `tests/golden/executor_cases.tsv` pins the agreement.
//
// Invariant: nothing here trusts the caller. The capability's own fields are
// re-serialised and re-MACed; a caller that edits `allowed_paths` after signing
// gets E_BAD_MAC, not a wider grant.

use std::collections::HashSet;

pub const OK: &str = "OK";
pub const E_BAD_MAC: &str = "E_BAD_MAC";
pub const E_UNKNOWN_KEY: &str = "E_UNKNOWN_KEY";
pub const E_NOT_YET_VALID: &str = "E_NOT_YET_VALID";
pub const E_EXPIRED: &str = "E_EXPIRED";
pub const E_CAP_MISMATCH: &str = "E_CAP_MISMATCH";
pub const E_TASK_MISMATCH: &str = "E_TASK_MISMATCH";
pub const E_NONCE_MISMATCH: &str = "E_NONCE_MISMATCH";
pub const E_NONCE_REPLAY: &str = "E_NONCE_REPLAY";
pub const E_ACTION_NOT_ALLOWED: &str = "E_ACTION_NOT_ALLOWED";
pub const E_PATH_SHAPE: &str = "E_PATH_SHAPE";
pub const E_PATH_NOT_ALLOWED: &str = "E_PATH_NOT_ALLOWED";
pub const E_VALUE_TOO_LARGE: &str = "E_VALUE_TOO_LARGE";
pub const E_VALUE_SHAPE: &str = "E_VALUE_SHAPE";

pub const MAC_VERSION: &str = "boot-cap-v1";
pub const AUDIT_VERSION: &str = "boot-audit-v1";
const MAX_SEGMENT: usize = 255;
const MAX_DEPTH: usize = 16;

// ---------------------------------------------------------------------------
// SHA-256
// ---------------------------------------------------------------------------

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&sha256(data))
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 and constant-time comparison
// ---------------------------------------------------------------------------

const BLOCK: usize = 64;

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(BLOCK + message.len());
    let mut outer = Vec::with_capacity(BLOCK + 32);
    for i in 0..BLOCK {
        inner.push(k[i] ^ 0x36);
        outer.push(k[i] ^ 0x5c);
    }
    inner.extend_from_slice(message);
    outer.extend_from_slice(&sha256(&inner));
    sha256(&outer)
}

pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    hex(&hmac_sha256(key, message))
}

/// Constant-time equality. Length differences leak length only, which is public.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Protocol serialisation — must match schemas.py byte for byte
// ---------------------------------------------------------------------------

fn push_field(out: &mut String, name: &str, raw: &str) {
    out.push_str(name);
    out.push('=');
    out.push_str(&raw.len().to_string());
    out.push(':');
    out.push_str(raw);
    out.push('\n');
}

pub struct CapFields<'a> {
    pub cap_id: &'a str,
    pub task_id: &'a str,
    pub instruction_hash: &'a str,
    pub tool_id: &'a str,
    pub actions: &'a [String],
    pub paths: &'a [String],
    pub max_value: i64,
    pub nonce: &'a str,
    pub issued_at: i64,
    pub expires_at: i64,
    pub key_id: &'a str,
}

pub fn capability_mac_message(f: &CapFields) -> Vec<u8> {
    let mut out = String::new();
    out.push_str(MAC_VERSION);
    out.push('\n');
    push_field(&mut out, "cap_id", f.cap_id);
    push_field(&mut out, "task_id", f.task_id);
    push_field(&mut out, "instruction_hash", f.instruction_hash);
    push_field(&mut out, "tool_id", f.tool_id);
    push_field(&mut out, "actions", &f.actions.join("\u{1f}"));
    push_field(&mut out, "paths", &f.paths.join("\u{1f}"));
    push_field(&mut out, "max_value", &f.max_value.to_string());
    push_field(&mut out, "nonce", f.nonce);
    push_field(&mut out, "issued_at", &f.issued_at.to_string());
    push_field(&mut out, "expires_at", &f.expires_at.to_string());
    push_field(&mut out, "key_id", f.key_id);
    out.into_bytes()
}

pub fn capability_mac_hex(key: &[u8], f: &CapFields) -> String {
    hmac_sha256_hex(key, &capability_mac_message(f))
}

/// Audit row material. Hashing lives here so the chain is independent of the
/// storage engine; both the SQLite log and the in-memory log use this shape.
pub fn audit_row_hex(row: &[(&str, &str)]) -> String {
    let mut out = String::from(AUDIT_VERSION);
    out.push('\n');
    for (name, raw) in row {
        push_field(&mut out, name, raw);
    }
    sha256_hex(out.as_bytes())
}

// ---------------------------------------------------------------------------
// Path and value rules
// ---------------------------------------------------------------------------

pub fn normalize_path(path: &str) -> Option<String> {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') {
        return None;
    }
    if path.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f) {
        return None;
    }
    let segments: Vec<&str> = path.split('/').collect();
    if segments.len() > MAX_DEPTH {
        return None;
    }
    for seg in &segments {
        if *seg == "" || *seg == "." || *seg == ".." {
            return None;
        }
        if seg.len() > MAX_SEGMENT {
            return None;
        }
    }
    Some(segments.join("/"))
}

pub fn path_allowed(normalized: &str, allowed: &[String]) -> bool {
    for root in allowed {
        let r = root.trim_end_matches('/');
        if normalized == r || normalized.starts_with(&format!("{}/", r)) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// decide: pure, total, no I/O
// ---------------------------------------------------------------------------

pub struct Capability {
    pub cap_id: String,
    pub task_id: String,
    pub instruction_hash: String,
    pub tool_id: String,
    pub allowed_actions: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub max_value: i64,
    pub nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub key_id: String,
    pub mac: String,
}

pub struct Proposal {
    pub task_id: String,
    pub cap_id: String,
    pub action: String,
    pub path: String,
    pub value: String,
    pub reason: String,
    pub nonce: String,
}

pub struct Decision {
    pub verdict: &'static str,
    pub detail: String,
    pub normalized_path: Option<String>,
    pub value_hash: Option<String>,
}

impl Decision {
    fn reject(verdict: &'static str, detail: impl Into<String>) -> Self {
        Decision { verdict, detail: detail.into(), normalized_path: None, value_hash: None }
    }
    pub fn ok(&self) -> bool {
        self.verdict == OK
    }
}

pub fn decide(
    cap: &Capability,
    proposal: &Proposal,
    keys: &[(String, Vec<u8>)],
    active_key_id: &str,
    now: i64,
    consumed_nonces: &HashSet<String>,
) -> Decision {
    // 1. Signature first: nothing else is disclosed to an unsigned caller.
    if !ct_eq(cap.key_id.as_bytes(), active_key_id.as_bytes()) {
        return Decision::reject(E_UNKNOWN_KEY, "key_id is not the active key");
    }
    let key = match keys.iter().find(|(id, _)| ct_eq(id.as_bytes(), cap.key_id.as_bytes())) {
        Some((_, k)) => k,
        None => return Decision::reject(E_UNKNOWN_KEY, "no key material for key_id"),
    };
    let mut actions = cap.allowed_actions.clone();
    actions.sort();
    let fields = CapFields {
        cap_id: &cap.cap_id,
        task_id: &cap.task_id,
        instruction_hash: &cap.instruction_hash,
        tool_id: &cap.tool_id,
        actions: &actions,
        paths: &cap.allowed_paths,
        max_value: cap.max_value,
        nonce: &cap.nonce,
        issued_at: cap.issued_at,
        expires_at: cap.expires_at,
        key_id: &cap.key_id,
    };
    let expected = capability_mac_hex(key, &fields);
    if !ct_eq(expected.as_bytes(), cap.mac.as_bytes()) {
        return Decision::reject(E_BAD_MAC, "capability MAC does not verify");
    }

    // 2. Validity window.
    if now < cap.issued_at {
        return Decision::reject(E_NOT_YET_VALID, format!("now={} precedes issued_at={}", now, cap.issued_at));
    }
    if now >= cap.expires_at {
        return Decision::reject(E_EXPIRED, format!("now={} at/after expires_at={}", now, cap.expires_at));
    }

    // 3. Binding.
    if proposal.cap_id != cap.cap_id {
        return Decision::reject(E_CAP_MISMATCH, "proposal.cap_id != capability.cap_id");
    }
    if proposal.task_id != cap.task_id {
        return Decision::reject(E_TASK_MISMATCH, "proposal.task_id != capability.task_id");
    }

    // 4. Nonce.
    if !ct_eq(proposal.nonce.as_bytes(), cap.nonce.as_bytes()) {
        return Decision::reject(E_NONCE_MISMATCH, "proposal.nonce != capability.nonce");
    }
    if consumed_nonces.contains(&proposal.nonce) {
        return Decision::reject(E_NONCE_REPLAY, "capability already consumed");
    }

    // 5. Action.
    if !cap.allowed_actions.iter().any(|a| a == &proposal.action) {
        return Decision::reject(E_ACTION_NOT_ALLOWED, format!("action {:?} not in capability", proposal.action));
    }

    // 6. Path shape, then scope.
    let normalized = match normalize_path(&proposal.path) {
        Some(n) => n,
        None => return Decision::reject(E_PATH_SHAPE, format!("path {:?} is not a safe relative path", proposal.path)),
    };
    if !path_allowed(&normalized, &cap.allowed_paths) {
        return Decision::reject(
            E_PATH_NOT_ALLOWED,
            format!("path {:?} outside {:?}", normalized, cap.allowed_paths),
        );
    }

    // 7. Value: byte length, matching Python's len(encode()).
    if proposal.value.as_bytes().len() as i64 > cap.max_value {
        return Decision::reject(
            E_VALUE_TOO_LARGE,
            format!("{} bytes > max_value {}", proposal.value.as_bytes().len(), cap.max_value),
        );
    }
    if proposal.value.contains('\0') {
        return Decision::reject(E_VALUE_SHAPE, "value contains NUL");
    }

    Decision {
        verdict: OK,
        detail: "verified".into(),
        normalized_path: Some(normalized),
        value_hash: Some(sha256_hex(proposal.value.as_bytes())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // Long input exercises multi-block + padding length encoding.
        let long = vec![b'a'; 1000];
        assert_eq!(
            sha256_hex(&long),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case_2() {
        let key = b"Jefe";
        let mac = hmac_sha256_hex(key, b"what do ya want for nothing?");
        assert_eq!(mac, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn hmac_sha256_long_key() {
        let key = vec![0xaa_u8; 131];
        let mac = hmac_sha256_hex(&key, b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(mac, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    }

    #[test]
    fn path_shape_rules() {
        assert!(normalize_path("notes/a.md").is_some());
        assert!(normalize_path("/etc/passwd").is_none());
        assert!(normalize_path("notes/../../etc").is_none());
        assert!(normalize_path("notes//a").is_none());
        assert!(normalize_path("notes\\a").is_none());
        assert!(normalize_path("notes/a\u{1}").is_none());
    }

    #[test]
    fn scope_is_subtree() {
        let roots = vec!["notes".to_string()];
        assert!(path_allowed("notes", &roots));
        assert!(path_allowed("notes/a/b.md", &roots));
        assert!(!path_allowed("notesx/a.md", &roots));
    }

    fn sample() -> (Capability, Vec<u8>) {
        let key = vec![7u8; 32];
        let mut cap = Capability {
            cap_id: "cap-1".into(),
            task_id: "task-1".into(),
            instruction_hash: sha256_hex(b"summarise"),
            tool_id: "notes".into(),
            allowed_actions: vec!["write".into()],
            allowed_paths: vec!["notes".into()],
            max_value: 8192,
            nonce: "0123456789abcdef0123456789abcdef".into(),
            issued_at: 1000,
            expires_at: 1300,
            key_id: "k1".into(),
            mac: String::new(),
        };
        let mut actions = cap.allowed_actions.clone();
        actions.sort();
        let fields = CapFields {
            cap_id: &cap.cap_id,
            task_id: &cap.task_id,
            instruction_hash: &cap.instruction_hash,
            tool_id: &cap.tool_id,
            actions: &actions,
            paths: &cap.allowed_paths,
            max_value: cap.max_value,
            nonce: &cap.nonce,
            issued_at: cap.issued_at,
            expires_at: cap.expires_at,
            key_id: &cap.key_id,
        };
        cap.mac = capability_mac_hex(&key, &fields);
        (cap, key)
    }

    #[test]
    fn valid_proposal_commits() {
        let (cap, key) = sample();
        let p = Proposal {
            task_id: "task-1".into(),
            cap_id: "cap-1".into(),
            action: "write".into(),
            path: "notes/x.md".into(),
            value: "hello".into(),
            reason: "r".into(),
            nonce: cap.nonce.clone(),
        };
        let d = decide(&cap, &p, &[("k1".into(), key)], "k1", 1100, &HashSet::new());
        assert!(d.ok(), "{}", d.detail);
        assert_eq!(d.normalized_path.as_deref(), Some("notes/x.md"));
    }

    #[test]
    fn widened_scope_breaks_mac() {
        let (mut cap, key) = sample();
        cap.allowed_paths.push("etc".into());
        let p = Proposal {
            task_id: "task-1".into(),
            cap_id: "cap-1".into(),
            action: "write".into(),
            path: "etc/passwd".into(),
            value: "x".into(),
            reason: "r".into(),
            nonce: cap.nonce.clone(),
        };
        let d = decide(&cap, &p, &[("k1".into(), key)], "k1", 1100, &HashSet::new());
        assert_eq!(d.verdict, E_BAD_MAC);
    }
}
# junk
