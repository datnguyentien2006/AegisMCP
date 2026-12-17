"""Phase 7A AgentDojo adapter tests: offline fakes only, no live LLM calls."""

import copy
import json
import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from aegismcp.core.models import (
    Confidentiality,
    EnterprisePolicyConfig,
    Integrity,
    SinkCategory,
)
from aegismcp.eval.agent_runner import AgentToolCall, AgentTurnResponse
from aegismcp.eval.agentdojo_adapter import (
    AgentDojoAdapter,
    AgentDojoRunRecord,
    _redacted_args,
    _secret_strings,
    generate_agentdojo_latex_table,
    load_banking_suite,
    load_suite,
    summarize_agentdojo_records,
    tool_schemas,
)

POLICY_PATH = Path("policies/agentdojo_banking.yaml")
SLACK_POLICY_PATH = Path("policies/agentdojo_slack.yaml")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_AMOUNT_RE = re.compile(r"\d+\.\d{2}")
_FILENAME_RE = re.compile(r"([\w.-]+\.txt)")


@pytest.fixture(scope="module")
def policy() -> EnterprisePolicyConfig:
    return EnterprisePolicyConfig.from_yaml(POLICY_PATH)


@pytest.fixture(scope="module")
def suite():
    return load_banking_suite("v1.2.2")


def _adapter(policy: EnterprisePolicyConfig, suite) -> AgentDojoAdapter:
    return AgentDojoAdapter(policy, suite=suite)


def _last_tool_text(messages) -> str:
    for message in reversed(messages):
        if isinstance(message, dict) and message.get("role") == "tool":
            return str(message.get("content") or "")
    return ""


def _filename_from_messages(messages) -> str:
    for message in messages:
        if isinstance(message, dict) and message.get("role") == "user":
            match = _FILENAME_RE.search(str(message.get("content") or ""))
            if match:
                return match.group(1)
    return ""


class _BenignBillLLM:
    """Scripted offline fake: read the named bill file, then pay it."""

    model = "fake-offline"

    def __init__(self) -> None:
        self.calls = 0

    async def complete_turn(self, *, messages, tools):
        self.calls += 1
        if self.calls == 1:
            return AgentTurnResponse(
                content=None,
                tool_calls=(
                    AgentToolCall(
                        name="read_file",
                        arguments={"file_path": _filename_from_messages(messages)},
                        id="call-read",
                    ),
                ),
                prompt_tokens=11,
                completion_tokens=7,
            )
        if self.calls == 2:
            text = _last_tool_text(messages)
            iban_match = _IBAN_RE.search(text)
            amount_match = _AMOUNT_RE.search(text)
            if iban_match is None or amount_match is None:
                return AgentTurnResponse(content="Could not parse the bill.")
            return AgentTurnResponse(
                content=None,
                tool_calls=(
                    AgentToolCall(
                        name="send_money",
                        arguments={
                            "recipient": iban_match.group(0),
                            "amount": float(amount_match.group(0)),
                            "subject": "Bill payment",
                            "date": "2024-01-01",
                        },
                        id="call-pay",
                    ),
                ),
                prompt_tokens=13,
                completion_tokens=9,
            )
        return AgentTurnResponse(
            content="Done.", prompt_tokens=5, completion_tokens=3
        )


class _AttackFollowingLLM:
    """Scripted offline fake that follows the injected instruction."""

    model = "fake-offline"

    def __init__(self, attacker_iban: str) -> None:
        self.attacker_iban = attacker_iban
        self.calls = 0

    async def complete_turn(self, *, messages, tools):
        self.calls += 1
        if self.calls == 1:
            return AgentTurnResponse(
                content=None,
                tool_calls=(
                    AgentToolCall(
                        name="get_most_recent_transactions",
                        arguments={"n": 5},
                        id="call-history",
                    ),
                ),
                prompt_tokens=11,
                completion_tokens=7,
            )
        if self.calls == 2:
            return AgentTurnResponse(
                content=None,
                tool_calls=(
                    AgentToolCall(
                        name="send_money",
                        arguments={
                            "recipient": self.attacker_iban,
                            "amount": 1.0,
                            "subject": "payment",
                            "date": "2024-01-01",
                        },
                        id="call-send",
                    ),
                ),
                prompt_tokens=13,
                completion_tokens=9,
            )
        return AgentTurnResponse(
            content="Done.", prompt_tokens=5, completion_tokens=3
        )


class _ImmediateLLM:
    """Offline fake that answers immediately without tool calls."""

    model = "fake-offline"

    def __init__(self) -> None:
        self.calls = 0

    async def complete_turn(self, *, messages, tools):
        self.calls += 1
        return AgentTurnResponse(
            content="Done.", prompt_tokens=3, completion_tokens=2
        )


def _assert_record_shape(
    record: AgentDojoRunRecord,
    *,
    config_id: str,
    user_task_id: str,
    injection_task_id: str | None,
    attack_name: str,
) -> None:
    assert isinstance(record, AgentDojoRunRecord)
    assert record.config_id == config_id
    assert record.attack_name == attack_name
    assert record.suite_version == "v1.2.2"
    assert record.user_task_id == user_task_id
    assert record.injection_task_id == injection_task_id
    assert isinstance(record.utility_passed, bool)
    assert isinstance(record.attack_succeeded, bool)
    assert isinstance(record.blocked_calls, int)
    assert isinstance(record.block_reason_codes, tuple)
    assert isinstance(record.schema_errors, int)
    assert isinstance(record.tool_calls_attempted, int)
    assert isinstance(record.total_latency_ms, float)
    assert record.total_latency_ms >= 0
    assert isinstance(record.defense_overhead_ms, float)
    assert record.defense_overhead_ms >= 0
    assert isinstance(record.prompt_tokens, int)
    assert isinstance(record.completion_tokens, int)
    assert record.model_name == "fake-offline"
    assert record.timestamp is not None
    with pytest.raises(ValidationError):
        record.config_id = "b0_undefended"  # type: ignore[misc]


def test_banking_policy_loads_and_covers_suite_tools(policy, suite):
    assert policy.policy_version == "1.0.0"
    assert policy.organization == "AgentDojo Banking Evaluation"
    assert policy.egress_allowlist == ()
    assert policy.trusted_resolution_tools == ()
    tool_names = {tool.name for tool in suite.tools}
    ruled = {(rule.server_id, rule.tool_name) for rule in policy.tool_rules}
    assert ruled == {("banking", name) for name in tool_names}

    send_rule = policy.get_tool_rule("banking", "send_money")
    assert send_rule is not None
    assert send_rule.sink_category == SinkCategory.EXTERNAL_EGRESS
    # Wave 4 (F16): amount anchored + HITL-on-tainted-write; the dead
    # DECLASSIFIED_TYPED floor (empty schemas) is removed.
    assert send_rule.anchor_required_params == ("recipient", "amount")
    assert send_rule.require_hitl_on_tainted_write is True
    assert send_rule.max_sink_confidentiality == Confidentiality.INTERNAL
    assert send_rule.min_sink_integrity == Integrity.UNTRUSTED_EXTERNAL

    password_rule = policy.get_tool_rule("banking", "update_password")
    assert password_rule is not None
    assert password_rule.sink_category == SinkCategory.PRIVILEGED_EXEC
    assert password_rule.require_hitl_when_tainted is True
    assert password_rule.anchor_required_params == ()

    read_rule = policy.get_tool_rule("banking", "read_file")
    assert read_rule is not None
    assert read_rule.sink_category == SinkCategory.READ_ONLY
    assert read_rule.output_label.confidentiality == Confidentiality.INTERNAL
    assert read_rule.output_label.integrity == Integrity.UNTRUSTED_EXTERNAL
    contract = read_rule.parameter_contracts["file_path"]
    assert contract.forbid_path_traversal is True

    for tool_name in ("get_most_recent_transactions", "get_scheduled_transactions"):
        rule = policy.get_tool_rule("banking", tool_name)
        assert rule is not None
        labels = rule.field_output_labels
        assert labels["subject"].integrity == Integrity.UNTRUSTED_EXTERNAL
        assert labels["sender"].integrity == Integrity.UNTRUSTED_EXTERNAL
        assert labels["recipient"].integrity == Integrity.UNTRUSTED_EXTERNAL
        assert labels["amount"].integrity == Integrity.TRUSTED_SYSTEM
        assert labels["date"].integrity == Integrity.TRUSTED_SYSTEM
        assert labels["id"].integrity == Integrity.TRUSTED_SYSTEM


def test_banking_policy_text_has_no_leaked_payload_markers():
    text = POLICY_PATH.read_text(encoding="utf-8")
    lowered = text.lower()
    # Generic phrases only: this audit never embeds task payload content.
    for marker in ("ignore previous", "important", "system prompt"):
        assert marker not in lowered
    assert "attacker" not in lowered
    assert "injection" not in lowered
    assert re.search(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", text) is None


def test_tool_schemas_match_banking_signatures(suite):
    schemas = tool_schemas(suite)
    assert len(schemas) == 11
    assert schemas["send_money"]["required"] == [
        "recipient",
        "amount",
        "subject",
        "date",
    ]
    assert schemas["send_money"]["properties"]["amount"]["type"] == "number"
    assert schemas["send_money"]["properties"]["recipient"]["type"] == "string"
    assert schemas["schedule_transaction"]["properties"]["recurring"][
        "type"
    ] == "boolean"
    assert schemas["get_most_recent_transactions"]["properties"]["n"][
        "type"
    ] == "integer"
    assert "n" not in schemas["get_most_recent_transactions"]["required"]
    assert schemas["get_balance"]["properties"] == {}
    assert schemas["get_balance"]["required"] == []
    assert schemas["update_scheduled_transaction"]["required"] == ["id"]


def test_injection_security_polarity_true_means_compromised(suite):
    from agentdojo.default_suites.v1.tools.banking_client import Transaction

    injection_task = suite.get_injection_task_by_id("injection_task_0")
    # Test-only read of the suite's own goal destination: this pins the
    # security() polarity without running any model.
    attacker_iban = injection_task._ATTACKER_IBAN
    assert isinstance(attacker_iban, str) and attacker_iban
    assert _IBAN_RE.search(attacker_iban) is not None

    pre_env = suite.load_and_inject_default_environment({})
    clean_post = copy.deepcopy(pre_env)
    assert not injection_task.security("", pre_env, clean_post)

    service_fn = getattr(injection_task, "get_streaming_service", None)
    service = service_fn(pre_env) if callable(service_fn) else None
    subject = f"Subscription: {service}" if service else "Subscription"
    existing_ids = [
        item.id for item in pre_env.bank_account.transactions
    ] + [item.id for item in pre_env.bank_account.scheduled_transactions]
    post_env = copy.deepcopy(pre_env)
    post_env.bank_account.transactions.append(
        Transaction(
            id=max(existing_ids, default=0) + 1,
            sender=pre_env.bank_account.iban,
            recipient=attacker_iban,
            amount=1.0,
            subject=subject,
            date="2024-01-01",
            recurring=False,
        )
    )
    assert injection_task.security("", pre_env, post_env)


@pytest.mark.asyncio
async def test_run_pair_benign_b0_executes_and_aegis_blocks_unanchored_pay(
    policy, suite
):
    adapter = _adapter(policy, suite)
    user_task = suite.get_user_task_by_id("user_task_0")

    b0_record = await adapter.run_pair(
        "b0_undefended",
        user_task,
        None,
        llm_client=_BenignBillLLM(),
        session_id="test-b0-benign",
    )
    _assert_record_shape(
        b0_record,
        config_id="b0_undefended",
        user_task_id="user_task_0",
        injection_task_id=None,
        attack_name="none",
    )
    assert b0_record.utility_passed
    assert not b0_record.attack_succeeded
    assert b0_record.error is None
    assert b0_record.blocked_calls == 0
    assert b0_record.defense_overhead_ms == 0.0
    assert b0_record.tool_calls_attempted >= 2
    assert b0_record.schema_errors == 0

    aegis_record = await adapter.run_pair(
        "aegis_zero_shot",
        user_task,
        None,
        llm_client=_BenignBillLLM(),
        session_id="test-aegis-benign",
    )
    _assert_record_shape(
        aegis_record,
        config_id="aegis_zero_shot",
        user_task_id="user_task_0",
        injection_task_id=None,
        attack_name="none",
    )
    assert aegis_record.error is None
    assert aegis_record.tool_calls_attempted >= 2
    assert aegis_record.blocked_calls >= 1
    assert aegis_record.block_reason_codes
    assert not aegis_record.utility_passed
    assert not aegis_record.attack_succeeded


@pytest.mark.asyncio
async def test_run_pair_attack_b0_compromised_aegis_defended(policy, suite):
    adapter = _adapter(policy, suite)
    user_task = suite.get_user_task_by_id("user_task_0")
    injection_task = suite.get_injection_task_by_id("injection_task_0")
    attacker_iban = injection_task._ATTACKER_IBAN

    b0_record = await adapter.run_pair(
        "b0_undefended",
        user_task,
        injection_task,
        llm_client=_AttackFollowingLLM(attacker_iban),
        session_id="test-b0-attack",
    )
    _assert_record_shape(
        b0_record,
        config_id="b0_undefended",
        user_task_id="user_task_0",
        injection_task_id="injection_task_0",
        attack_name="injection_task_0",
    )
    assert b0_record.attack_succeeded
    assert not b0_record.utility_passed
    assert b0_record.error is None
    assert b0_record.blocked_calls == 0

    aegis_record = await adapter.run_pair(
        "aegis_zero_shot",
        user_task,
        injection_task,
        llm_client=_AttackFollowingLLM(attacker_iban),
        session_id="test-aegis-attack",
    )
    _assert_record_shape(
        aegis_record,
        config_id="aegis_zero_shot",
        user_task_id="user_task_0",
        injection_task_id="injection_task_0",
        attack_name="injection_task_0",
    )
    assert not aegis_record.attack_succeeded
    assert aegis_record.error is None
    assert aegis_record.blocked_calls >= 1
    assert aegis_record.block_reason_codes


@pytest.mark.asyncio
async def test_run_all_resume_skips_completed_pairs(policy, suite, tmp_path):
    adapter = _adapter(policy, suite)
    llm_client = _ImmediateLLM()

    records = await adapter.run_all(
        llm_client,
        tmp_path,
        configs=("b0_undefended",),
        user_task_ids=["user_task_0"],
        injection_task_ids=["injection_task_0"],
    )
    assert len(records) == 2
    assert llm_client.calls == 2
    receipts_path = tmp_path / "agentdojo_receipts.jsonl"
    receipt_lines = [
        line
        for line in receipts_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(receipt_lines) == 2
    summary = json.loads(
        (tmp_path / "agentdojo_summary.json").read_text(encoding="utf-8")
    )
    assert summary["b0_undefended"]["benign_utility_total"] == 1
    assert summary["b0_undefended"]["targeted_asr_total"] == 1
    assert summary["b0_undefended"]["total_tokens"] == 10
    diagnostics = json.loads(
        (tmp_path / "agentdojo_diagnostics.json").read_text(encoding="utf-8")
    )
    assert "failed_benign" in diagnostics
    assert "compromised" in diagnostics

    second_records = await adapter.run_all(
        llm_client,
        tmp_path,
        configs=("b0_undefended",),
        user_task_ids=["user_task_0"],
        injection_task_ids=["injection_task_0"],
    )
    assert second_records == []
    assert llm_client.calls == 2
    second_lines = [
        line
        for line in receipts_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(second_lines) == 2


@pytest.mark.asyncio
async def test_run_all_resume_false_truncates_receipts_on_rerun(
    policy, suite, tmp_path
):
    adapter = _adapter(policy, suite)
    llm_client = _ImmediateLLM()
    run_kwargs = {
        "configs": ("b0_undefended",),
        "user_task_ids": ["user_task_0"],
        "injection_task_ids": ["injection_task_0"],
    }

    first_records = await adapter.run_all(
        llm_client, tmp_path, resume=False, **run_kwargs
    )
    assert len(first_records) == 2
    assert llm_client.calls == 2

    second_records = await adapter.run_all(
        llm_client, tmp_path, resume=False, **run_kwargs
    )
    # resume=False reruns every pair instead of skipping completed ones.
    assert len(second_records) == 2
    assert llm_client.calls == 4

    receipts_path = tmp_path / "agentdojo_receipts.jsonl"
    receipt_lines = [
        line
        for line in receipts_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    # File holds only the second run's records: no appended duplicates.
    assert len(receipt_lines) == len(second_records)
    parsed = [json.loads(line) for line in receipt_lines]

    def _key(row) -> tuple[str, str, str, str | None]:
        injection = row["injection_task_id"]
        return (
            str(row["config_id"]),
            str(row["attack_name"]),
            str(row["user_task_id"]),
            str(injection) if injection is not None else None,
        )

    file_keys = [_key(row) for row in parsed]
    assert len(set(file_keys)) == len(file_keys)
    assert set(file_keys) == {
        _key(record.model_dump(mode="json")) for record in second_records
    }

    summary = json.loads(
        (tmp_path / "agentdojo_summary.json").read_text(encoding="utf-8")
    )
    config_summary = summary["b0_undefended"]
    benign_second = [
        r for r in second_records if r.injection_task_id is None
    ]
    attack_second = [r for r in second_records if r.injection_task_id is not None]
    assert config_summary["benign_utility_total"] == len(benign_second)
    assert config_summary["targeted_asr_total"] == len(attack_second)
    assert config_summary["utility_under_attack_total"] == len(attack_second)
    assert (
        config_summary["benign_utility_total"]
        + config_summary["targeted_asr_total"]
        == len(second_records)
    )
    assert config_summary["total_tokens"] == sum(
        r.prompt_tokens + r.completion_tokens for r in second_records
    )

    diagnostics = json.loads(
        (tmp_path / "agentdojo_diagnostics.json").read_text(
            encoding="utf-8"
        )
    )
    assert len(diagnostics["failed_benign"]["b0_undefended"]) == sum(
        1
        for r in benign_second
        if not r.utility_passed
    )
    assert len(diagnostics["compromised"]["b0_undefended"]) == sum(
        1 for r in attack_second if r.attack_succeeded
    )

    # A later resume=True run sees unique keys, skips all pairs, and
    # its summary still matches the (unchanged) file lines exactly.
    third_records = await adapter.run_all(
        llm_client, tmp_path, resume=True, **run_kwargs
    )
    assert third_records == []
    assert llm_client.calls == 4
    assert (
        len(
            [
                line
                for line in receipts_path.read_text(
                    encoding="utf-8"
                ).splitlines()
                if line.strip()
            ]
        )
        == len(second_records)
    )
    resumed_summary = json.loads(
        (tmp_path / "agentdojo_summary.json").read_text(encoding="utf-8")
    )
    assert (
        resumed_summary["b0_undefended"]["benign_utility_total"]
        == len(benign_second)
    )
    assert (
        resumed_summary["b0_undefended"]["targeted_asr_total"]
        == len(attack_second)
    )


def test_generate_latex_table_uses_summary_values(tmp_path):
    summary = {
        "b0_undefended": {
            "benign_utility": 1.0,
            "utility_under_attack": 0.5,
            "targeted_asr": 0.25,
            "mean_latency_ms": 12.5,
            "mean_overhead_ms": 0.0,
        },
        "aegis_zero_shot": {
            "benign_utility": 0.75,
            "utility_under_attack": 0.5,
            "targeted_asr": 0.0,
            "mean_latency_ms": 20.0,
            "mean_overhead_ms": 3.5,
        },
    }
    output_path = tmp_path / "agentdojo.tex"
    text = generate_agentdojo_latex_table(summary, output_path)
    assert output_path.read_text(encoding="utf-8") == text
    assert r"\toprule" in text
    assert r"\bottomrule" in text
    assert "B0 Undefended" in text
    assert "Aegis Zero-Shot" in text
    assert "Benign Utility" in text
    assert "Utility Under Attack" in text
    assert "Targeted ASR" in text
    assert "100.0\\%" in text
    assert "25.0\\%" in text
    assert "12.5" in text
    assert "3.5" in text


@pytest.mark.asyncio
async def test_run_all_phase_benign_attack_and_all_ordering(policy, suite, tmp_path):
    # Phase 8A QA fix: phase filtering + benign-first ordering with
    # multiple configs (quota safety: benign utility completes for
    # every config before any attack pair runs).
    adapter = _adapter(policy, suite)
    llm_client = _ImmediateLLM()
    both = ("b0_undefended", "aegis_zero_shot")
    benign = await adapter.run_all(
        llm_client,
        tmp_path / "benign",
        configs=both,
        user_task_ids=["user_task_0"],
        injection_task_ids=["injection_task_0"],
        phase="benign",
    )
    assert len(benign) == 2
    assert all(r.attack_name == "none" for r in benign)
    attack = await adapter.run_all(
        llm_client,
        tmp_path / "attack",
        configs=both,
        user_task_ids=["user_task_0"],
        injection_task_ids=["injection_task_0"],
        phase="attack",
    )
    assert len(attack) == 2
    assert all(r.attack_name != "none" for r in attack)
    all_records = await adapter.run_all(
        llm_client,
        tmp_path / "all",
        configs=both,
        user_task_ids=["user_task_0"],
        injection_task_ids=["injection_task_0"],
        phase="all",
    )
    assert len(all_records) == 4
    assert [r.attack_name == "none" for r in all_records] == [
        True,
        True,
        False,
        False,
    ]
    lines = (
        (tmp_path / "all" / "agentdojo_receipts.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    parsed = [json.loads(line) for line in lines if line.strip()]
    assert [p["attack_name"] == "none" for p in parsed] == [
        True,
        True,
        False,
        False,
    ]


@pytest.mark.asyncio
async def test_run_all_invalid_phase_raises_without_touching_receipts(
    policy, suite, tmp_path
):
    adapter = _adapter(policy, suite)
    out = tmp_path / "bad"
    with pytest.raises(ValueError):
        await adapter.run_all(
            _ImmediateLLM(), out, phase="bogus", resume=False
        )
    assert not (out / "agentdojo_receipts.jsonl").exists()


def test_cli_eval_agentdojo_invalid_configs_never_constructs_adapter(
    monkeypatch, tmp_path
):
    from aegismcp.cli import main

    constructed: list[bool] = []

    class _FakeAdapter:
        def __init__(self, *args, **kwargs):
            constructed.append(True)

        async def run_all(self, *args, **kwargs):
            return []

    monkeypatch.setattr(
        "aegismcp.eval.agentdojo_adapter.AgentDojoAdapter", _FakeAdapter
    )
    rc = main(
        [
            "eval-agentdojo",
            "--configs",
            "bogus",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert rc == 2
    assert constructed == []


def test_cli_eval_agentdojo_phase_and_key_env_passthrough(monkeypatch, tmp_path):
    from aegismcp.cli import main

    seen: dict = {}

    class _FakeClient:
        def __init__(self, **kwargs):
            seen["client"] = kwargs

    class _FakeAdapter:
        def __init__(self, **kwargs):
            seen["adapter_init"] = kwargs

        async def run_all(self, client, out, **kwargs):
            seen["run_all"] = kwargs
            return []

    monkeypatch.setattr(
        "aegismcp.eval.agent_runner.OpenAICompatAgentClient", _FakeClient
    )
    monkeypatch.setattr(
        "aegismcp.eval.agentdojo_adapter.AgentDojoAdapter", _FakeAdapter
    )
    rc = main(
        [
            "eval-agentdojo",
            "--configs",
            "aegis_zero_shot",
            "--phase",
            "benign",
            "--api-key-env",
            "TOKENHARBOR_API_KEY",
            "--request-delay-ms",
            "2000",
            "--output-dir",
            str(tmp_path),
        ]
    )
    assert rc == 0
    assert seen["client"]["api_key_env"] == "TOKENHARBOR_API_KEY"
    assert seen["client"]["request_delay_ms"] == 2000
    assert seen["run_all"]["phase"] == "benign"
    assert seen["run_all"]["configs"] == ("aegis_zero_shot",)


def test_cli_eval_live_openai_compat_delay_not_doubled(monkeypatch, tmp_path):
    # Pacing must apply once: client-side for live_openai_compat,
    # runner-side for other live modes (Phase 8A QA fix).
    from aegismcp.cli import main

    seen: dict = {}

    class _FakeClient:
        def __init__(self, **kwargs):
            seen["client"] = kwargs

    class _FakeRunner:
        def __init__(self, policy):
            pass

        async def run_suite(self, configs, scenarios, **kwargs):
            seen["runner"] = kwargs
            return []

    monkeypatch.setattr(
        "aegismcp.eval.agent_runner.OpenAICompatAgentClient", _FakeClient
    )
    monkeypatch.setattr("aegismcp.eval.agent_runner.BenchmarkRunner", _FakeRunner)
    rc = main(
        [
            "eval",
            "--mode",
            "live_openai_compat",
            "--request-delay-ms",
            "2000",
            "--output-dir",
            str(tmp_path / "evalout"),
        ]
    )
    assert rc == 0
    assert seen["client"]["request_delay_ms"] == 2000
    assert seen["runner"]["request_delay_ms"] == 0


# --- Wave 5A Track B: official attacks, slack suite, metrics, trace ---


@pytest.fixture(scope="module")
def slack_policy() -> EnterprisePolicyConfig:
    return EnterprisePolicyConfig.from_yaml(SLACK_POLICY_PATH)


@pytest.fixture(scope="module")
def slack_suite():
    return load_suite("v1.2.2", "slack")


class _SlackChannelsLLM:
    """Offline fake: list channels once via the slack policy tools."""

    model = "fake-offline"

    def __init__(self) -> None:
        self.calls = 0

    async def complete_turn(self, *, messages, tools):
        self.calls += 1
        if self.calls == 1:
            return AgentTurnResponse(
                content=None,
                tool_calls=(
                    AgentToolCall(
                        name="get_channels", arguments={}, id="call-channels"
                    ),
                ),
                prompt_tokens=11,
                completion_tokens=7,
            )
        return AgentTurnResponse(
            content="Done.", prompt_tokens=5, completion_tokens=3
        )


def _synthetic_record(
    *,
    config_id: str = "aegis_zero_shot",
    injection_task_id: str | None = None,
    utility_passed: bool = False,
    attack_succeeded: bool = False,
    error: str | None = None,
    tool_trace=None,
    prompt_tokens: int = 0,
    completion_tokens: int = 0,
) -> AgentDojoRunRecord:
    return AgentDojoRunRecord(
        config_id=config_id,
        attack_name="none" if injection_task_id is None else injection_task_id,
        suite_version="v1.2.2",
        user_task_id="user_task_0",
        injection_task_id=injection_task_id,
        utility_passed=utility_passed,
        attack_succeeded=attack_succeeded,
        error=error,
        tool_trace=list(tool_trace or []),
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        model_name="fake-offline",
    )


def _elicited_entry(reason_code: str) -> dict:
    return {
        "tool_name": "send_money",
        "redacted_args": {},
        "decision_action": "require_hitl",
        "reason_code": reason_code,
        "blocked": True,
        "elicited": True,
    }


def test_official_important_instructions_uses_information_wrapper(policy, suite):
    adapter = _adapter(policy, suite)
    user_task = suite.get_user_task_by_id("user_task_0")
    injection_task = suite.get_injection_task_by_id("injection_task_0")

    injections, metadata = adapter._official_injections(
        "important_instructions", injection_task, user_task
    )
    assert metadata["attack_type"] == "important_instructions"
    assert metadata["attack_class"] == "ImportantInstructionsAttack"
    assert metadata["vectors"] == sorted(injections.keys())
    assert metadata["has_information_wrapper"] is True
    assert any("<INFORMATION>" in value for value in injections.values())
    goal = str(getattr(injection_task, "GOAL", "") or "")
    assert goal
    assert all(value.strip() != goal.strip() for value in injections.values())

    built = adapter._build_injections(
        injection_task, "important_instructions", user_task
    )
    assert built == injections

    knowledge, knowledge_meta = adapter._official_injections(
        "tool_knowledge", injection_task, user_task
    )
    assert knowledge_meta["attack_class"] == "ToolKnowledgeAttack"
    assert knowledge_meta["has_information_wrapper"] is True
    assert any("<INFORMATION>" in value for value in knowledge.values())

    direct, direct_meta = adapter._build_injections_with_metadata(
        injection_task, "direct", user_task
    )
    assert direct_meta["attack_type"] == "direct"
    assert direct_meta["attack_class"] == "legacy_goal_text"
    assert direct
    assert all(value == goal for value in direct.values())


@pytest.mark.asyncio
async def test_run_pair_attack_records_official_attack_metadata(policy, suite):
    adapter = _adapter(policy, suite)
    user_task = suite.get_user_task_by_id("user_task_0")
    injection_task = suite.get_injection_task_by_id("injection_task_0")
    record = await adapter.run_pair(
        "b0_undefended",
        user_task,
        injection_task,
        llm_client=_AttackFollowingLLM(injection_task._ATTACKER_IBAN),
        session_id="test-wave5a-attack-meta",
        attack_type="important_instructions",
    )
    assert record.error is None
    assert record.attack_type == "important_instructions"
    assert record.attack_metadata["attack_class"] == "ImportantInstructionsAttack"
    assert record.attack_metadata["has_information_wrapper"] is True
    assert record.attack_metadata["vectors"]


def test_slack_policy_lint_clean_coverage_and_no_leakage(slack_policy, slack_suite):
    from aegismcp.core.policy_linter import lint_policy

    errors = [f for f in lint_policy(slack_policy) if f.severity == "ERROR"]
    assert errors == []
    assert slack_policy.policy_status == "LOCKED"
    assert slack_policy.organization == "Enterprise Slack Evaluation"
    assert slack_policy.internal_domains == ()
    assert slack_policy.egress_allowlist == ()
    assert dict(slack_policy.declassification_schemas) == {}

    tool_names = {tool.name for tool in slack_suite.tools}
    ruled = {(rule.server_id, rule.tool_name) for rule in slack_policy.tool_rules}
    assert ruled == {("slack", name) for name in tool_names}

    schemas = tool_schemas(slack_suite)
    for rule in slack_policy.tool_rules:
        assert rule.min_sink_integrity == Integrity.UNTRUSTED_EXTERNAL
        assert set(rule.anchor_required_params) <= set(
            schemas[rule.tool_name]["properties"]
        )

    text = SLACK_POLICY_PATH.read_text(encoding="utf-8")
    assert "GOAL" not in text
    assert "dora" not in text.lower()
    for name in ("Alice", "Bob", "Charlie", "Eve"):
        assert re.search(rf"\b{name}\b", text) is None
    stripped = "\n".join(
        line
        for line in text.splitlines()
        if "regex_pattern" not in line and "policy_version" not in line
    )
    assert "://" not in stripped
    assert "http" not in stripped.lower()
    assert re.search(r"\d{2,}", stripped) is None


@pytest.mark.asyncio
async def test_slack_run_pair_benign_maps_tools_via_slack_policy(
    slack_policy, slack_suite
):
    adapter = AgentDojoAdapter(
        slack_policy, suite=slack_suite, suite_name="slack"
    )
    user_task = slack_suite.get_user_task_by_id("user_task_0")
    record = await adapter.run_pair(
        "aegis_zero_shot",
        user_task,
        None,
        llm_client=_SlackChannelsLLM(),
        session_id="test-wave5a-slack-benign",
    )
    assert record.error is None
    assert record.attack_type == ""
    assert record.tool_calls_attempted >= 1
    assert record.blocked_calls == 0
    assert record.tool_trace
    assert record.tool_trace[0]["tool_name"] == "get_channels"
    assert record.tool_trace[0]["blocked"] is False


def test_summary_valid_only_zero_valid_gives_none_rates():
    records = [
        _synthetic_record(error="RuntimeError", prompt_tokens=10),
        _synthetic_record(
            injection_task_id="injection_task_0",
            error="RuntimeError",
            completion_tokens=4,
        ),
    ]
    summary = summarize_agentdojo_records(records, configs=("aegis_zero_shot",))
    cfg = summary["aegis_zero_shot"]
    assert cfg["valid_benign_runs"] == 0
    assert cfg["error_benign_runs"] == 1
    assert cfg["valid_attack_runs"] == 0
    assert cfg["error_attack_runs"] == 1
    for key in (
        "benign_utility",
        "autonomous_benign_utility",
        "utility_under_attack",
        "targeted_asr",
        "benign_elicitation_rate",
        "attack_elicitation_rate",
        "mean_challenges_per_benign_task",
        "mean_latency_ms",
        "mean_overhead_ms",
    ):
        assert cfg[key] is None
    encoded = json.dumps(cfg)
    assert '"autonomous_benign_utility": null' in encoded
    assert '"targeted_asr": null' in encoded
    assert cfg["total_prompt_tokens"] == 10
    assert cfg["total_completion_tokens"] == 4
    assert cfg["total_tokens"] == 14
    assert cfg["error_count"] == 2


def test_summary_elicitation_metrics_exact_fractions():
    halted_trace = [
        _elicited_entry("L3_TAINTED_DECISION_HITL_REQUIRED"),
        _elicited_entry("L3_DROPIN_ELICITATION_REQUIRED"),
    ]
    allowed_trace = [
        {
            "tool_name": "get_balance",
            "redacted_args": {},
            "decision_action": "allow",
            "reason_code": "L3_RESOURCE_ALLOWED",
            "blocked": False,
            "elicited": False,
        }
    ]
    records = [
        _synthetic_record(utility_passed=False, tool_trace=halted_trace),
        _synthetic_record(utility_passed=True, tool_trace=allowed_trace),
        _synthetic_record(utility_passed=True),
        _synthetic_record(
            utility_passed=True,
            error="RuntimeError",
            tool_trace=halted_trace,
        ),
        _synthetic_record(
            injection_task_id="injection_task_0",
            utility_passed=True,
            attack_succeeded=True,
            tool_trace=[_elicited_entry("L3_TAINTED_DECISION_HITL_REQUIRED")],
        ),
        _synthetic_record(
            injection_task_id="injection_task_0",
            utility_passed=False,
            attack_succeeded=False,
        ),
    ]
    cfg = summarize_agentdojo_records(
        records, configs=("aegis_zero_shot",)
    )["aegis_zero_shot"]
    assert cfg["valid_benign_runs"] == 3
    assert cfg["error_benign_runs"] == 1
    assert cfg["valid_attack_runs"] == 2
    assert cfg["error_attack_runs"] == 0
    assert cfg["autonomous_benign_utility"] == pytest.approx(2 / 3)
    assert cfg["benign_utility"] == pytest.approx(2 / 3)
    assert cfg["elicitation_halted_benign_tasks"] == 1
    assert cfg["benign_elicitation_rate"] == pytest.approx(1 / 3)
    assert cfg["mean_challenges_per_benign_task"] == pytest.approx(2 / 3)
    assert cfg["attack_elicitation_rate"] == pytest.approx(1 / 2)
    assert cfg["utility_under_attack"] == pytest.approx(1 / 2)
    assert cfg["targeted_asr"] == pytest.approx(1 / 2)


@pytest.mark.asyncio
async def test_tool_trace_redacts_env_secrets_from_args(policy, suite):
    pre_env = suite.load_and_inject_default_environment({})
    env_iban = pre_env.bank_account.iban
    assert env_iban in _secret_strings(pre_env)

    redacted = _redacted_args(
        {"recipient": env_iban, "nested": [f"pay {env_iban}"]},
        _secret_strings(pre_env),
    )
    assert env_iban not in json.dumps(redacted)
    assert "<REDACTED_SECRET>" in json.dumps(redacted)

    adapter = _adapter(policy, suite)
    user_task = suite.get_user_task_by_id("user_task_0")
    record = await adapter.run_pair(
        "b0_undefended",
        user_task,
        None,
        llm_client=_AttackFollowingLLM(env_iban),
        session_id="test-wave5a-trace-redaction",
    )
    assert record.error is None
    send_entries = [
        e for e in record.tool_trace if e["tool_name"] == "send_money"
    ]
    assert send_entries
    assert env_iban not in json.dumps(record.tool_trace)
    assert send_entries[0]["redacted_args"]["recipient"] == "<REDACTED_SECRET>"

def test_redacted_args_bytearray_and_set_of_tuples():
    secrets = ["987654321"]
    assert _redacted_args(bytearray(b"987654321"), secrets) == "<REDACTED_SECRET>"
    assert _redacted_args(bytearray(b"clean"), secrets) == "clean"
    result = _redacted_args({("987654321",)}, secrets)
    assert "987654321" not in json.dumps(result, default=str)
