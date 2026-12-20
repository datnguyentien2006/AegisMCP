"""Phase 5 tests: response compactor profiles/HTML and virtual blob store."""

import json

import pytest

from aegismcp.core.models import Confidentiality, Integrity
from aegismcp.finops.blob_store import BlobError, BlobProvenance, VirtualBlobStore
from aegismcp.finops.response_compactor import (
    compact_html,
    compact_json_value,
    compact_payload,
    detect_profile,
)


def _provenance() -> BlobProvenance:
    return BlobProvenance(
        source_node_id="node-1",
        confidentiality=Confidentiality.INTERNAL,
        integrity=Integrity.UNTRUSTED_EXTERNAL,
        compartments=frozenset({"team-a"}),
        server="github",
        operation="get_issue",
    )


def _offload(
    store: VirtualBlobStore, session_id: str, payload: str, *, threshold_tokens: int = 1
):
    result = store.maybe_offload(
        session_id, payload, _provenance(), threshold_tokens=threshold_tokens
    )
    assert result is not None
    return result


def test_github_profile_drops_avatar_keeps_url_and_body() -> None:
    payload = {
        "id": 42,
        "number": 7,
        "title": "Something broke",
        "state": "open",
        "html_url": "https://github.com/org/repo/issues/7",
        "node_id": "I_abc123",
        "body": "first line\n\nsecond   line",
        "user": {
            "login": "octocat",
            "id": 1,
            "avatar_url": "https://avatars.example/1",
            "followers_url": "https://api.example/followers",
            "gravatar_id": "deadbeef",
        },
    }
    result = compact_payload(payload, server="github", tool="get_issue")
    compacted = json.loads(result.compacted)
    assert result.profile == "github"
    assert compacted["html_url"] == payload["html_url"]
    assert compacted["body"] == payload["body"]
    assert compacted["id"] == 42
    assert compacted["number"] == 7
    assert compacted["title"] == payload["title"]
    assert compacted["state"] == "open"
    assert compacted["user"]["login"] == "octocat"
    assert "node_id" not in compacted
    assert "avatar_url" not in compacted["user"]
    assert "followers_url" not in compacted["user"]
    assert "gravatar_id" not in compacted["user"]


def test_jira_profile_drops_base_and_self_keeps_other_links() -> None:
    payload = {
        "self": "https://jira.example/rest/api/2/issue/1",
        "expand": "renderedFields",
        "iconUrl": "https://jira.example/icon.png",
        "_expandable": {"renderedFields": "https://jira.example/x"},
        "fields": {
            "summary": "Fix the thing",
            "avatarUrls": {"48x48": "https://jira.example/avatar.png"},
        },
        "_links": {
            "base": "https://jira.example/browse/ABC-1",
            "context": "https://jira.example/rest/context",
            "web": "https://jira.example/browse/ABC-1?full",
        },
    }
    compacted = compact_json_value(payload, profile="jira")
    assert "self" not in compacted
    assert "expand" not in compacted
    assert "iconUrl" not in compacted
    assert "_expandable" not in compacted
    assert "avatarUrls" not in compacted["fields"]
    assert compacted["fields"]["summary"] == "Fix the thing"
    assert "base" not in compacted["_links"]
    assert compacted["_links"]["context"] == "https://jira.example/rest/context"
    assert compacted["_links"]["web"] == "https://jira.example/browse/ABC-1?full"
    assert detect_profile("jira-mcp", "get_issue") == "jira"


def test_slack_blocks_dropped_only_when_text_present() -> None:
    with_text = {
        "text": "hello   there",
        "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": "hi"}}],
        "client_msg_id": "m1",
        "team": "T1",
        "ts_raw": "123.456",
    }
    compacted = compact_json_value(with_text, profile="slack")
    assert "blocks" not in compacted
    assert compacted["text"] == "hello there"
    assert "client_msg_id" not in compacted
    assert "team" not in compacted
    assert "ts_raw" not in compacted

    without_text = {"blocks": [{"type": "section"}], "user_team": "T1"}
    kept = compact_json_value(without_text, profile="slack")
    assert kept["blocks"] == [{"type": "section"}]
    assert "user_team" not in kept


def test_null_and_empty_values_removed_recursively() -> None:
    payload = {
        "a": None,
        "b": {},
        "c": [],
        "d": {"e": None, "f": 1},
        "g": [None, {}, {"h": None}, 2, False, 0],
        "note": "  padded   text  ",
    }
    compacted = compact_json_value(payload, profile="generic")
    assert compacted == {"d": {"f": 1}, "g": [2, False, 0], "note": "padded text"}


def test_vault_handle_container_preserved() -> None:
    payload = {
        "avatar_url": "<AEGIS_SEC_01>",
        "node_id": {"nested": "<AEGIS_SEC_02>"},
        "note": "token is <AEGIS_SEC_03> ok",
        "empty": {},
    }
    compacted = compact_json_value(payload, profile="github")
    dumped = json.dumps(compacted)
    assert "<AEGIS_SEC_01>" in dumped
    assert "<AEGIS_SEC_02>" in dumped
    assert "<AEGIS_SEC_03>" in dumped
    assert "empty" not in compacted


def test_log_repetition_collapsed_and_whitespace() -> None:
    text = "INFO   start\nERROR   boom\nERROR boom\nERROR  boom\nINFO done\n"
    result = compact_payload(text, server="generic-mcp", tool="run_logs")
    assert result.compacted.count("ERROR boom") == 1
    assert "... [repeated 3 times] ..." in result.compacted
    assert "INFO start" in result.compacted
    assert "INFO done" in result.compacted


def test_html_comments_style_script_stripped_and_reported() -> None:
    html = (
        "<style>.secret-rule { color: red; }</style>"
        "<script>secretScriptCall()</script>"
        "<!-- secret comment text -->"
        "<p>Visible body</p>"
    )
    markdown, hidden_count, hidden_kinds = compact_html(html)
    assert markdown == "Visible body"
    assert "secret-rule" not in markdown
    assert "secretScriptCall" not in markdown
    assert "secret comment" not in markdown
    assert hidden_count == 3
    assert hidden_kinds == ("comment", "script", "style")

    result = compact_payload(html, server="web", tool="fetch_page")
    assert result.hidden_markup_stripped == 3
    assert result.hidden_kinds == ("comment", "script", "style")
    assert "secret comment" not in result.compacted


def test_hidden_div_suppressed() -> None:
    html = (
        "<p>before</p>"
        '<div hidden>hidden one</div>'
        '<div aria-hidden="true">hidden two</div>'
        '<span style="display:none">hidden three</span>'
        '<span style="opacity: 0; font-size: 0px">hidden four</span>'
        "<p>after</p>"
    )
    markdown, hidden_count, hidden_kinds = compact_html(html)
    assert "before" in markdown
    assert "after" in markdown
    for secret in ("hidden one", "hidden two", "hidden three", "hidden four"):
        assert secret not in markdown
    assert hidden_count == 4
    assert hidden_kinds == ("hidden_element",)


def test_tracking_pixel_dropped_normal_image_kept() -> None:
    html = (
        '<p>chart</p><img src="https://t.example/p.gif" width="1" height="1">'
        '<img src="https://t.example/chart.png" alt="sales chart" width="640" height="480">'
    )
    markdown, hidden_count, hidden_kinds = compact_html(html)
    assert "p.gif" not in markdown
    assert "![sales chart](https://t.example/chart.png)" in markdown
    assert hidden_count == 1
    assert hidden_kinds == ("tracking_pixel",)


def test_html_heading_link_list_and_table_preserved() -> None:
    html = (
        "<h2>Quarterly results</h2>"
        '<p>See <a href="https://example.com/report">the report</a> now.</p>'
        "<ul><li>revenue grew</li><li>costs fell</li></ul>"
        "<table><tr><td>North</td><td>42</td></tr></table>"
    )
    markdown, hidden_count, _kinds = compact_html(html)
    assert "## Quarterly results" in markdown
    assert "[the report](https://example.com/report)" in markdown
    assert "- revenue grew" in markdown
    assert "- costs fell" in markdown
    assert "North | 42" in markdown
    assert hidden_count == 0


def test_token_accounting_fields_populated() -> None:
    payload = {
        "title": "A fairly long issue title with several words in it",
        "avatar_url": "https://avatars.example/" + "x" * 80,
        "body": "word " * 40,
    }
    result = compact_payload(payload, server="github", tool="create_issue")
    assert result.raw_tokens > 0
    assert result.compacted_tokens > 0
    assert result.compacted_tokens < result.raw_tokens
    assert result.estimator_kind
    assert result.tokens_saved == result.raw_tokens - result.compacted_tokens
    assert result.profile == "github"
    assert result.hidden_markup_stripped == 0
    assert result.hidden_kinds == ()


def test_blob_ids_sequential_pointer_schema_exact_and_stats() -> None:
    store = VirtualBlobStore()
    payload = "alpha line\nbeta line\ngamma line"
    first = _offload(store, "s1", payload, threshold_tokens=1)
    second = _offload(store, "s1", payload + "\ndelta line", threshold_tokens=1)

    assert first.blob.blob_id == "aegis://blob/b0001"
    assert second.blob.blob_id == "aegis://blob/b0002"
    assert first.pointer == {
        "aegis_blob_pointer": "aegis://blob/b0001",
        "total_tokens": first.blob.total_tokens,
        "total_lines": 3,
        "total_chars": len(payload),
        "preview_head": payload,
        "hint": (
            "Use aegis_read_slice(blob_id, offset, limit, grep_pattern) "
            "to inspect specific sections."
        ),
    }
    # A fresh store mints the same ids deterministically.
    replay = VirtualBlobStore()
    assert _offload(replay, "s1", payload, threshold_tokens=1).blob.blob_id == first.blob.blob_id

    stats = store.stats("s1")
    assert stats["blobs"] == 2
    assert stats["slices"] == 0
    assert stats["total_lines"] == 7
    assert stats["total_chars"] == len(payload) + len(payload) + len("\ndelta line")
    assert store.stats("unknown-session")["blobs"] == 0


def test_below_threshold_returns_none() -> None:
    store = VirtualBlobStore()
    assert store.maybe_offload("s1", "tiny payload", _provenance()) is None
    assert store.maybe_offload("s1", "tiny payload", _provenance(), threshold_tokens=10_000) is None
    assert store.stats("s1")["blobs"] == 0


def test_max_blobs_and_max_blob_bytes_raise() -> None:
    payload = "word " * 20
    small_store = VirtualBlobStore(max_blobs=1)
    _offload(small_store, "s1", payload, threshold_tokens=1)
    with pytest.raises(BlobError) as excinfo:
        small_store.maybe_offload("s1", payload, _provenance(), threshold_tokens=1)
    assert excinfo.value.reason_code == "MAX_BLOBS_EXCEEDED"

    byte_store = VirtualBlobStore(max_blob_bytes=8)
    with pytest.raises(BlobError) as excinfo:
        byte_store.maybe_offload("s1", payload, _provenance(), threshold_tokens=1)
    assert excinfo.value.reason_code == "MAX_BLOB_BYTES_EXCEEDED"
    assert byte_store.stats("s1")["blobs"] == 0


def test_cross_session_blob_not_found_and_blob_none() -> None:
    store = VirtualBlobStore()
    offloaded = _offload(store, "session-a", "secret-ish payload " * 5, threshold_tokens=1)
    blob_id = offloaded.blob.blob_id
    assert store.blob("session-a", blob_id) is not None
    assert store.blob("session-b", blob_id) is None
    with pytest.raises(BlobError) as excinfo:
        store.read_slice("session-b", blob_id)
    assert excinfo.value.reason_code == "BLOB_NOT_FOUND"
    assert store.read_slice("session-a", blob_id).text


def test_slice_offset_limit_caps_at_max_slice_chars() -> None:
    store = VirtualBlobStore(max_slice_chars=10)
    payload = "0123456789ABCDEFGHIJKLMNOP"
    offloaded = _offload(store, "s1", payload, threshold_tokens=1)
    blob_id = offloaded.blob.blob_id

    sliced = store.read_slice("s1", blob_id, offset=2, limit=100)
    assert sliced.text == payload[2:12]
    assert sliced.returned_chars == 10
    assert sliced.total_chars == len(payload)
    assert sliced.truncated is True
    assert sliced.provenance == _provenance()

    tail = store.read_slice("s1", blob_id, offset=24, limit=100)
    assert tail.text == payload[24:]
    assert tail.truncated is False

    with pytest.raises(BlobError):
        store.read_slice("s1", blob_id, offset=-1)
    with pytest.raises(BlobError):
        store.read_slice("s1", blob_id, limit=0)


def test_grep_literal_works_and_unsafe_patterns_rejected() -> None:
    store = VirtualBlobStore()
    payload = "alpha ok\nERROR first failure\nbeta ok\nERROR second failure"
    offloaded = _offload(store, "s1", payload, threshold_tokens=1)
    blob_id = offloaded.blob.blob_id

    matched = store.read_slice("s1", blob_id, grep_pattern="ERROR")
    assert matched.text == "ERROR first failure\nERROR second failure"
    assert matched.grep_pattern == "ERROR"
    assert "beta" not in matched.text

    dotted = store.read_slice("s1", blob_id, grep_pattern="ERR.R")
    assert dotted.text == matched.text

    spaced = store.read_slice("s1", blob_id, grep_pattern="ERROR first")
    assert spaced.text == "ERROR first failure"

    with pytest.raises(BlobError) as excinfo:
        store.read_slice("s1", blob_id, grep_pattern="(a+)+$")
    assert excinfo.value.reason_code == "GREP_PATTERN_UNSAFE"

    with pytest.raises(BlobError) as excinfo:
        store.read_slice("s1", blob_id, grep_pattern="a" * 129)
    assert excinfo.value.reason_code == "GREP_PATTERN_TOO_LONG"

    with pytest.raises(BlobError):
        store.read_slice("s1", blob_id, grep_pattern="a+b")


def test_max_slices_enforced() -> None:
    store = VirtualBlobStore(max_slices=2)
    offloaded = _offload(store, "s1", "sliceable payload text " * 4, threshold_tokens=1)
    blob_id = offloaded.blob.blob_id
    assert store.read_slice("s1", blob_id).text
    assert store.read_slice("s1", blob_id, offset=3).text
    with pytest.raises(BlobError) as excinfo:
        store.read_slice("s1", blob_id)
    assert excinfo.value.reason_code == "MAX_SLICES_EXCEEDED"
    assert store.stats("s1")["slices"] == 2
