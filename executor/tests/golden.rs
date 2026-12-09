// Replays tests/golden/executor_cases.tsv through the Rust verifier.
//
// This is the test that keeps Rust and Python honest with each other. It is
// deliberately boring: parse the row, rebuild the objects, decide, compare the
// verdict string. No assertions about *why*, because "why" is Python's detail
// string and details are not protocol.

use std::collections::HashSet;
use std::path::PathBuf;

use boot_executor_core as core;

fn golden_path() -> PathBuf {
    // CARGO_MANIFEST_DIR is executor/, the golden file lives at repo root.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .join("tests/golden/executor_cases.tsv")
}

fn from_hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length: {s}");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("valid hex"))
        .collect()
}

fn from_hex_utf8(s: &str) -> String {
    String::from_utf8(from_hex(s)).expect("value bytes must be utf-8")
}

struct Row {
    cells: Vec<String>,
}

impl Row {
    fn get(&self, name: &str) -> &str {
        let idx = COLUMNS.iter().position(|c| *c == name).expect("known column");
        &self.cells[idx]
    }
    fn get_i64(&self, name: &str) -> i64 {
        self.get(name).parse().expect("int column")
    }
    fn get_list(&self, name: &str) -> Vec<String> {
        let raw = self.get(name);
        if raw.is_empty() {
            Vec::new()
        } else {
            raw.split(',').map(|s| s.to_string()).collect()
        }
    }
}

const COLUMNS: [&str; 25] = [
    "id", "key_hex", "active_key_id", "now", "consumed",
    "cap_id", "task_id", "instruction_hash", "tool_id", "actions", "paths",
    "max_value", "nonce", "issued_at", "expires_at", "key_id", "mac",
    "p_task_id", "p_cap_id", "p_action", "p_path", "p_value_hex", "p_reason", "p_nonce",
    "expected",
];

fn read_rows() -> Vec<Row> {
    let text = std::fs::read_to_string(golden_path()).expect("read golden file");
    let mut lines = text.lines();
    let header: Vec<String> = lines.next().expect("header").split('\t').map(String::from).collect();
    assert_eq!(
        header,
        COLUMNS.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        "golden header drifted from COLUMNS"
    );
    lines
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let cells: Vec<String> = line.split('\t').map(String::from).collect();
            assert_eq!(cells.len(), COLUMNS.len(), "row width: {line}");
            Row { cells }
        })
        .collect()
}

#[test]
fn golden_vectors_match_rust_verifier() {
    let rows = read_rows();
    assert!(rows.len() >= 30, "expected a full golden corpus, got {}", rows.len());

    let mut failures = Vec::new();
    for row in &rows {
        let cap = core::Capability {
            cap_id: row.get("cap_id").into(),
            task_id: row.get("task_id").into(),
            instruction_hash: row.get("instruction_hash").into(),
            tool_id: row.get("tool_id").into(),
            allowed_actions: row.get_list("actions"),
            allowed_paths: row.get_list("paths"),
            max_value: row.get_i64("max_value"),
            nonce: row.get("nonce").into(),
            issued_at: row.get_i64("issued_at"),
            expires_at: row.get_i64("expires_at"),
            key_id: row.get("key_id").into(),
            mac: row.get("mac").into(),
        };
        let proposal = core::Proposal {
            task_id: row.get("p_task_id").into(),
            cap_id: row.get("p_cap_id").into(),
            action: row.get("p_action").into(),
            path: row.get("p_path").into(),
            value: from_hex_utf8(row.get("p_value_hex")),
            reason: row.get("p_reason").into(),
            nonce: row.get("p_nonce").into(),
        };
        let key = from_hex(row.get("key_hex"));
        let keys = vec![(row.get("key_id").to_string(), key)];
        let consumed: HashSet<String> = row.get_list("consumed").into_iter().collect();

        // Rebuild the MAC independently: a mismatch here means the *message
        // format* diverged, which is a stronger failure than a verdict mismatch.
        let mut actions = cap.allowed_actions.clone();
        actions.sort();
        let fields = core::CapFields {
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
        let recomputed = core::capability_mac_hex(&keys[0].1, &fields);

        let decision = core::decide(&cap, &proposal, &keys, row.get("active_key_id"), row.get_i64("now"), &consumed);

        if decision.verdict != row.get("expected") {
            failures.push(format!(
                "{}: rust={} expected={} ({})",
                row.get("id"),
                decision.verdict,
                row.get("expected"),
                decision.detail
            ));
        }
        // Rows that are expected to pass signature must have a matching MAC.
        let sig_ok = !matches!(
            row.get("expected"),
            core::E_BAD_MAC | core::E_UNKNOWN_KEY
        );
        if sig_ok && recomputed != cap.mac {
            failures.push(format!(
                "{}: MAC message format diverged (rust {} vs golden {})",
                row.get("id"),
                recomputed,
                cap.mac
            ));
        }
    }

    assert!(failures.is_empty(), "golden failures:\n{}", failures.join("\n"));
}

#[test]
fn every_verdict_constant_appears_in_golden() {
    let rows = read_rows();
    let seen: HashSet<&str> = rows.iter().map(|r| r.get("expected")).collect();
    for v in [
        core::OK, core::E_BAD_MAC, core::E_UNKNOWN_KEY, core::E_NOT_YET_VALID, core::E_EXPIRED,
        core::E_CAP_MISMATCH, core::E_TASK_MISMATCH, core::E_NONCE_MISMATCH, core::E_NONCE_REPLAY,
        core::E_ACTION_NOT_ALLOWED, core::E_PATH_SHAPE, core::E_PATH_NOT_ALLOWED,
        core::E_VALUE_TOO_LARGE, core::E_VALUE_SHAPE,
    ] {
        assert!(seen.contains(v), "no golden case expects {v}");
    }
}
