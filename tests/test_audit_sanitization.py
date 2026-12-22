from zyron_api.persistence.audit import sanitize_audit_details


def test_audit_redacts_secret_like_fields_recursively():
    result = sanitize_audit_details({
        "action": "login",
        "refresh_token": "do-not-store-me",
        "nested": {"Authorization": "Bearer secret", "count": 2},
    })
    assert result["action"] == "login"
    assert result["refresh_token"] == "[REDACTED]"
    assert result["nested"]["Authorization"] == "[REDACTED]"
    assert result["nested"]["count"] == 2


def test_audit_bounds_nested_depth_and_large_collections():
    result = sanitize_audit_details({
        "items": list(range(150)),
        "nested": {"a": {"b": {"c": {"d": {"e": {"f": "x"}}}}}},
    })
    assert len(result["items"]) == 101
    assert result["items"][-1] == "[truncated]"
    assert result["nested"]["a"]["b"]["c"]["d"]["e"]["f"] == "[depth-limited]"


def test_audit_replaces_oversized_metadata():
    result = sanitize_audit_details({f"field_{index}": "x" * 1000 for index in range(100)})
    assert result["truncated"] is True
    assert result["original_size_bytes"] > 16_384
