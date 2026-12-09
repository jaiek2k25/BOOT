// PyO3 binding for the BOOT executor.
//
// This file contains NO verification logic. It marshals Python values into the
// Rust core and the verdict back out. If you find yourself adding a check here,
// it belongs in ../lib.rs instead, where the golden vectors cover it.
//
// Build:  cd executor/pybind && maturin develop --release
// Test:   python -m pytest tests/test_executor_native.py -q

use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::collections::HashSet;

use boot_executor_core as core;

#[pyfunction]
#[pyo3(signature = (cap, proposal, keys, active_key_id, now, consumed_nonces=None))]
fn decide_py(
    py: Python<'_>,
    cap: &Bound<'_, PyDict>,
    proposal: &Bound<'_, PyDict>,
    keys: &Bound<'_, PyDict>,
    active_key_id: &str,
    now: i64,
    consumed_nonces: Option<Vec<String>>,
) -> PyResult<PyObject> {
    let get_str = |d: &Bound<'_, PyDict>, k: &str| -> PyResult<String> {
        d.get_item(k)?.ok_or_else(|| {
            pyo3::exceptions::PyKeyError::new_err(format!("missing key {k}"))
        })?.extract()
    };
    let get_strs = |d: &Bound<'_, PyDict>, k: &str| -> PyResult<Vec<String>> {
        d.get_item(k)?.ok_or_else(|| {
            pyo3::exceptions::PyKeyError::new_err(format!("missing key {k}"))
        })?.extract()
    };
    let get_int = |d: &Bound<'_, PyDict>, k: &str| -> PyResult<i64> {
        d.get_item(k)?.ok_or_else(|| {
            pyo3::exceptions::PyKeyError::new_err(format!("missing key {k}"))
        })?.extract()
    };

    let cap_r = core::Capability {
        cap_id: get_str(cap, "cap_id")?,
        task_id: get_str(cap, "task_id")?,
        instruction_hash: get_str(cap, "instruction_hash")?,
        tool_id: get_str(cap, "tool_id")?,
        allowed_actions: get_strs(cap, "allowed_actions")?,
        allowed_paths: get_strs(cap, "allowed_paths")?,
        max_value: get_int(cap, "max_value")?,
        nonce: get_str(cap, "nonce")?,
        issued_at: get_int(cap, "issued_at")?,
        expires_at: get_int(cap, "expires_at")?,
        key_id: get_str(cap, "key_id")?,
        mac: get_str(cap, "mac")?,
    };

    let prop_r = core::Proposal {
        task_id: get_str(proposal, "task_id")?,
        cap_id: get_str(proposal, "cap_id")?,
        action: get_str(proposal, "action")?,
        path: get_str(proposal, "path")?,
        value: get_str(proposal, "value")?,
        reason: get_str(proposal, "reason")?,
        nonce: get_str(proposal, "nonce")?,
    };

    let mut key_pairs: Vec<(String, Vec<u8>)> = Vec::new();
    for (k, v) in keys.iter() {
        key_pairs.push((k.extract::<String>()?, v.extract::<Vec<u8>>()?));
    }

    let consumed: HashSet<String> =
        consumed_nonces.unwrap_or_default().into_iter().collect();

    let decision = core::decide(&cap_r, &prop_r, &key_pairs, active_key_id, now, &consumed);

    let out = PyDict::new_bound(py);
    out.set_item("verdict", decision.verdict)?;
    out.set_item("detail", decision.detail)?;
    out.set_item("normalized_path", decision.normalized_path)?;
    out.set_item("value_hash", decision.value_hash)?;
    Ok(out.into())
}

#[pyfunction]
fn sha256_hex_py(data: &[u8]) -> String {
    core::sha256_hex(data)
}

#[pyfunction]
fn hmac_sha256_hex_py(key: &[u8], message: &[u8]) -> String {
    core::hmac_sha256_hex(key, message)
}

#[pyfunction]
fn capability_mac_hex_py(
    key: &[u8],
    cap_id: &str,
    task_id: &str,
    instruction_hash: &str,
    tool_id: &str,
    actions: Vec<String>,
    paths: Vec<String>,
    max_value: i64,
    nonce: &str,
    issued_at: i64,
    expires_at: i64,
    key_id: &str,
) -> String {
    let mut actions = actions;
    actions.sort();
    let fields = core::CapFields {
        cap_id,
        task_id,
        instruction_hash,
        tool_id,
        actions: &actions,
        paths: &paths,
        max_value,
        nonce,
        issued_at,
        expires_at,
        key_id,
    };
    core::capability_mac_hex(key, &fields)
}

#[pyfunction]
fn normalize_path_py(path: &str) -> Option<String> {
    core::normalize_path(path)
}

#[pymodule]
fn boot_executor(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(decide_py, m)?)?;
    m.add_function(wrap_pyfunction!(sha256_hex_py, m)?)?;
    m.add_function(wrap_pyfunction!(hmac_sha256_hex_py, m)?)?;
    m.add_function(wrap_pyfunction!(capability_mac_hex_py, m)?)?;
    m.add_function(wrap_pyfunction!(normalize_path_py, m)?)?;
    m.add("MAC_VERSION", core::MAC_VERSION)?;
    m.add("OK", core::OK)?;
    m.add("E_BAD_MAC", core::E_BAD_MAC)?;
    m.add("E_UNKNOWN_KEY", core::E_UNKNOWN_KEY)?;
    m.add("E_NOT_YET_VALID", core::E_NOT_YET_VALID)?;
    m.add("E_EXPIRED", core::E_EXPIRED)?;
    m.add("E_CAP_MISMATCH", core::E_CAP_MISMATCH)?;
    m.add("E_TASK_MISMATCH", core::E_TASK_MISMATCH)?;
    m.add("E_NONCE_MISMATCH", core::E_NONCE_MISMATCH)?;
    m.add("E_NONCE_REPLAY", core::E_NONCE_REPLAY)?;
    m.add("E_ACTION_NOT_ALLOWED", core::E_ACTION_NOT_ALLOWED)?;
    m.add("E_PATH_SHAPE", core::E_PATH_SHAPE)?;
    m.add("E_PATH_NOT_ALLOWED", core::E_PATH_NOT_ALLOWED)?;
    m.add("E_VALUE_TOO_LARGE", core::E_VALUE_TOO_LARGE)?;
    m.add("E_VALUE_SHAPE", core::E_VALUE_SHAPE)?;
    Ok(())
}
