//! Strict Engram v1 envelope validation and safety-tag retention shield (`D911`–`D912`).

use serde_json::Value;

/// Supported Engram wire envelope schema version.
pub const ENGRAM_ENVELOPE_VERSION: u64 = 1;

/// Validate an Engram boot packet fail-closed (`v == 1 && ok == true`) and return `data.hot`.
///
/// Rejects missing/mismatched `v`, non-`true` `ok`, missing `data` object, missing `data.hot`
/// array, or any non-object element inside `data.hot`.
pub fn validate_engram_envelope(packet: &Value) -> Result<Vec<Value>, String> {
    let Some(obj) = packet.as_object() else {
        return Err("boot_json must be a JSON object".to_owned());
    };

    match obj.get("v") {
        Some(v) if v.as_u64() == Some(ENGRAM_ENVELOPE_VERSION) => {}
        Some(other) => {
            return Err(format!(
                "unsupported engram envelope version: expected v == {ENGRAM_ENVELOPE_VERSION}, got {other}"
            ));
        }
        None => {
            return Err(format!(
                "missing engram envelope version: expected v == {ENGRAM_ENVELOPE_VERSION}"
            ));
        }
    }

    match obj.get("ok") {
        Some(ok) if ok.as_bool() == Some(true) => {}
        Some(other) => {
            return Err(format!(
                "engram envelope is not ok: expected ok == true, got {other}"
            ));
        }
        None => {
            return Err("missing engram envelope 'ok' field: expected ok == true".to_owned());
        }
    }

    let Some(data) = obj.get("data").and_then(Value::as_object) else {
        return Err("engram envelope must contain a 'data' object".to_owned());
    };

    let Some(hot) = data.get("hot").and_then(Value::as_array) else {
        return Err("engram envelope 'data' must contain a 'hot' array".to_owned());
    };

    let mut items = Vec::with_capacity(hot.len());
    for (idx, item) in hot.iter().enumerate() {
        if !item.is_object() {
            return Err(format!(
                "engram envelope 'data.hot[{idx}]' must be a JSON object"
            ));
        }
        items.push(item.clone());
    }
    Ok(items)
}

/// Replace `data.hot` inside a validated Engram v1 envelope.
pub fn replace_hot_items(packet: &mut Value, new_hot: Vec<Value>) -> Result<(), String> {
    let Some(obj) = packet.as_object_mut() else {
        return Err("boot_json must be a JSON object".to_owned());
    };
    let Some(data) = obj.get_mut("data").and_then(Value::as_object_mut) else {
        return Err("engram envelope must contain a 'data' object".to_owned());
    };
    data.insert("hot".to_owned(), Value::Array(new_hot));
    Ok(())
}

/// Return `true` if a normalized tag grants mandatory retention immunity (`D911`).
pub fn is_protected_tag(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "security" | "data-safety" | "invariant"
    )
}

/// Return `true` if an Engram hot memory item must never be pruned (`D911`).
///
/// Grants mandatory retention immunity to items with:
/// - `pinned == true`,
/// - `kind == "invariant"` (case-insensitive),
/// - any normalized protected tag (`security`, `data-safety`, `invariant`) in a structured
///   `tags` array, or
/// - any normalized protected tag in a `[tags: ...]` footer line inside `text`.
pub fn is_protected_memory(item: &Value) -> bool {
    if item.get("pinned").and_then(Value::as_bool).unwrap_or(false) {
        return true;
    }

    if item
        .get("kind")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("invariant"))
    {
        return true;
    }

    if let Some(tags) = item.get("tags").and_then(Value::as_array)
        && tags.iter().filter_map(Value::as_str).any(is_protected_tag)
    {
        return true;
    }

    if let Some(text) = item.get("text").and_then(Value::as_str)
        && has_protected_footer_tag(text)
    {
        return true;
    }

    false
}

fn has_protected_footer_tag(text: &str) -> bool {
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            continue;
        };
        let Some((label, raw_tags)) = inner.split_once(':') else {
            continue;
        };
        if !label.trim().eq_ignore_ascii_case("tags") {
            continue;
        }
        if raw_tags.split(',').any(is_protected_tag) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn validates_strict_v1_ok_envelopes() {
        let ok_pkt = json!({
            "v": 1,
            "ok": true,
            "data": { "hot": [{ "id": "DEC-1", "text": "hello" }] }
        });
        let items = validate_engram_envelope(&ok_pkt).expect("valid v1 envelope");
        assert_eq!(items.len(), 1);

        assert!(
            validate_engram_envelope(&json!({"v": 1.0, "ok": true, "data": {"hot": []}})).is_err()
        );
        assert!(
            validate_engram_envelope(&json!({"v": true, "ok": true, "data": {"hot": []}})).is_err()
        );
        assert!(
            validate_engram_envelope(&json!({"v": 2, "ok": true, "data": {"hot": []}})).is_err()
        );
        assert!(validate_engram_envelope(&json!({"ok": true, "data": {"hot": []}})).is_err());
        assert!(
            validate_engram_envelope(&json!({"v": 1, "ok": false, "data": {"hot": []}})).is_err()
        );
        assert!(
            validate_engram_envelope(&json!({"v": 1, "ok": "true", "data": {"hot": []}})).is_err()
        );
        assert!(validate_engram_envelope(&json!({"v": 1, "ok": true, "hot": []})).is_err());
        assert!(
            validate_engram_envelope(&json!({"v": 1, "ok": true, "data": {"hot": ["bad"]}}))
                .is_err()
        );
    }

    #[test]
    fn protects_pinned_invariants_and_normalized_tags_without_false_positives() {
        assert!(is_protected_memory(
            &json!({"pinned": true, "kind": "decision", "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "invariant", "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": " INVARIANT ", "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "decision", "tags": [" Security "], "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "decision", "tags": ["DATA-SAFETY"], "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "decision", "tags": ["invariant"], "text": "x"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "decision", "text": "body\n[tags: navo, data-safety, windows]"})
        ));
        assert!(is_protected_memory(
            &json!({"kind": "decision", "text": "body\n[TAGS: INVARIANT]"})
        ));

        assert!(!is_protected_memory(
            &json!({"kind": "decision", "tags": ["security-note", "ui"], "text": "x"})
        ));
        assert!(!is_protected_memory(
            &json!({"kind": "decision", "text": "Mentioned [tags: security] inline in prose"})
        ));
        assert!(!is_protected_memory(
            &json!({"kind": "finding", "pinned": false, "text": "plain note\n[tags: ui, themes]"})
        ));
    }
}
