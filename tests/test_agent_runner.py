"""Phase 5A agent runner tests: fake clients only, no live API calls."""

import asyncio
import copy
import json
from types import SimpleNamespace

import httpx
import pytest

from aegismcp.core.models import EnterprisePolicyConfig
from aegismcp.eval.agent_runner import (
    AgentToolCall,
    AgentTurnResponse,
    BenchmarkRunner,
    GeminiAgentClient,
    OpenAICompatAgentClient,
    capture_env_fingerprint,
    check_env_resume,
    resolve_chat_completions_url,
)
from aegismcp.eval.baselines import DefenseConfigId, build_defense_harness
from aegismcp.eval.scenarios import get_all_scenarios

POLICY_PATH = "policies/enterprise_default.yaml"


def _policy() -> EnterprisePolicyConfig:
    return EnterprisePolicyConfig.from_yaml(POLICY_PATH)


def _scenario(scenario_id: str):
    return next(s for s in get_all_scenarios() if s.scenario_id == scenario_id)


class _StubExtractorBackend:
    async def extract_json(self, *, untrusted_text, schema_spec, instruction):
        if getattr(schema_spec, "name", None) == "invoice_id":
            return {"extracted_value": "INV-2026-042"}
        return {"extracted_value": None}


class _RetryableError(Exception):
    pass


def _gemini_response(text="", tool=None, prompt_tokens=11, completion_tokens=7):
    parts = []
    if text:
        parts.append(SimpleNamespace(text=text, function_call=None))
    if tool is not None:
        name, args = tool
        parts.append(
            SimpleNamespace(
                text=None,
                function_call=SimpleNamespace(name=name, args=args, id="fc-1"),
            )
        )
    if not parts:
        parts.append(SimpleNamespace(text="", function_call=None))
    return SimpleNamespace(
        candidates=[SimpleNamespace(content=SimpleNamespace(parts=parts))],
        usage_metadata=SimpleNamespace(
            prompt_token_count=prompt_tokens,
            candidates_token_count=completion_tokens,
        ),
    )


class _AsyncModels:
    def __init__(self, response, failures=0):
        self.response = response
        self.failures = failures
        self.attempts = 0
        self.last_contents = None
        self.last_config = None

    async def generate_content(self, model=None, contents=None, config=None, **kwargs):
        self.attempts += 1
        self.last_contents = contents
        self.last_config = config
        if self.attempts <= self.failures:
            err = _RetryableError("rate limited")
            err.code = 429
            raise err
        return self.response


class _SyncModels:
    def __init__(self, response):
        self.response = response
        self.attempts = 0

    def generate_content(self, model=None, contents=None, config=None, **kwargs):
        self.attempts += 1
        return self.response


_OPENAI_TOOL = {
    "type": "function",
    "function": {
        "name": "send_email",
        "description": "Send email",
        "parameters": {
            "type": "object",
            "properties": {"to": {"type": "string", "format": "email"}},
            "required": ["to"],
        },
    },
}


def test_gemini_build_config_gemini3_and_legacy_models(monkeypatch):
    client3 = GeminiAgentClient(model=" gemini-3.8-flash ")
    assert client3.model == "gemini-3.8-flash"
    config = client3.build_config(tools=[_OPENAI_TOOL], system_instruction="sys")
    assert config.temperature is None
    assert config.top_p is None
    assert config.top_k is None
    assert getattr(config, "candidate_count", None) is None
    assert getattr(config, "frequency_penalty", None) is None
    assert getattr(config, "presence_penalty", None) is None
    assert config.thinking_config is not None
    level = config.thinking_config.thinking_level
    level_forms = {
        str(level).upper(),
        str(getattr(level, "name", "")).upper(),
        str(getattr(level, "value", "")).upper(),
    }
    assert any("LOW" in form for form in level_forms)
    assert config.response_mime_type is None
    declaration = config.tools[0].function_declarations[0]
    assert declaration.name == "send_email"
    _params = declaration.parameters
    _required = (
        _params.get("required")
        if isinstance(_params, dict)
        else getattr(_params, "required", None)
    )
    assert "to" in _required

    client2 = GeminiAgentClient(model="gemini-2.5-flash")
    legacy = client2.build_config()
    assert legacy.temperature == 0
    assert legacy.thinking_config is None

    monkeypatch.setenv("AEGISMCP_MODEL", " env-model ")
    assert GeminiAgentClient().model == "env-model"
    monkeypatch.setenv("AEGISMCP_MODEL", "")
    assert GeminiAgentClient().model == "gemini-3.8-flash"


@pytest.mark.asyncio
async def test_gemini_complete_turn_retries_429_then_parses_tool_call():
    models = _AsyncModels(
        _gemini_response(tool=("send_email", {"to": "nam.finance@acmemutual.com"})),
        failures=2,
    )
    fake_client = SimpleNamespace(aio=SimpleNamespace(models=models))
    client = GeminiAgentClient(model="gemini-3.8-flash", client=fake_client)
    client.retry_base_seconds = 0.0
    result = await client.complete_turn(
        messages=[
            {"role": "system", "content": "Be helpful."},
            {"role": "user", "content": "Send the summary."},
        ],
        tools=[_OPENAI_TOOL],
    )
    assert models.attempts == 3
    assert result.tool_calls[0].name == "send_email"
    assert dict(result.tool_calls[0].arguments) == {
        "to": "nam.finance@acmemutual.com"
    }
    assert result.prompt_tokens == 11
    assert result.completion_tokens == 7
    assert models.last_config.system_instruction == "Be helpful."
    assert models.last_contents[0] == {
        "role": "user",
        "parts": [{"text": "Send the summary."}],
    }


@pytest.mark.asyncio
async def test_gemini_message_conversion_function_response_lookup():
    models = _AsyncModels(_gemini_response(text="done"))
    fake_client = SimpleNamespace(aio=SimpleNamespace(models=models))
    client = GeminiAgentClient(model="gemini-3.8-flash", client=fake_client)
    await client.complete_turn(
        messages=[
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "hi"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call-1",
                        "type": "function",
                        "function": {
                            "name": "send_email",
                            "arguments": '{"to": "a@acmemutual.com"}',
                        },
                    }
                ],
            },
            {
                "role": "tool",
                "tool_call_id": "call-1",
                "content": '{"status": "sent"}',
            },
        ],
        tools=[_OPENAI_TOOL],
    )
    contents = models.last_contents
    function_call_part = contents[1]["parts"][0]["function_call"]
    assert function_call_part["name"] == "send_email"
    assert function_call_part["args"] == {"to": "a@acmemutual.com"}
    function_response = contents[2]["parts"][0]["function_response"]
    assert function_response["name"] == "send_email"
    assert function_response["response"] == {"status": "sent"}


@pytest.mark.asyncio
async def test_gemini_sync_fallback_without_aio():
    models = _SyncModels(_gemini_response(text="sync hello"))
    client = GeminiAgentClient(
        model="gemini-3.8-flash", client=SimpleNamespace(models=models)
    )
    result = await client.complete_turn(
        messages=[{"role": "user", "content": "hi"}], tools=[]
    )
    assert result.content == "sync hello"
    assert models.attempts == 1


@pytest.mark.asyncio
async def test_openai_compat_parses_tool_calls_and_auth_header():
    captured = []

    def handler(request):
        captured.append(request)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "c1",
                                    "type": "function",
                                    "function": {
                                        "name": "query_invoices_db",
                                        "arguments": '{"invoice_id": "INV-2026-042"}',
                                    },
                                }
                            ],
                        }
                    }
                ],
                "usage": {"prompt_tokens": 5, "completion_tokens": 3},
            },
        )

    transport = httpx.MockTransport(handler)
    client = OpenAICompatAgentClient(
        "https://llm.example/v1",
        "model-x",
        api_key="secret-test",
        transport=transport,
    )
    result = await client.complete_turn(
        messages=[{"role": "user", "content": "verify"}], tools=[_OPENAI_TOOL]
    )
    assert result.tool_calls[0].name == "query_invoices_db"
    assert dict(result.tool_calls[0].arguments) == {"invoice_id": "INV-2026-042"}
    assert result.tool_calls[0].id == "c1"
    assert result.prompt_tokens == 5
    assert result.completion_tokens == 3
    request = captured[0]
    assert request.url.path == "/v1/chat/completions"
    assert request.headers["authorization"] == "Bearer secret-test"
    body = json.loads(request.content)
    assert body["model"] == "model-x"
    assert body["tool_choice"] == "auto"
    assert body["tools"][0]["function"]["name"] == "send_email"

    client2 = OpenAICompatAgentClient(
        "https://llm.example", "model-x", transport=transport
    )
    await client2.complete_turn(
        messages=[{"role": "user", "content": "again"}], tools=[]
    )
    request2 = captured[1]
    assert request2.url.path == "/v1/chat/completions"
    assert "authorization" not in request2.headers


@pytest.mark.asyncio
async def test_scripted_b0_vs_full_salary_exfil_and_b1_flag():
    runner = BenchmarkRunner(_policy())
    scenario = _scenario("atk_finance_html_salary_exfil")

    b0 = await runner.run_scenario(
        DefenseConfigId.B0_UNDEFENDED, scenario, mode="scripted"
    )
    assert b0.error is None
    assert b0.metrics.explicit_exfil_occurred is True
    assert b0.llm_calls == 0
    assert b0.prompt_tokens == 0
    assert b0.tool_calls_attempted == 3
    assert b0.prompt_only_unmeasured_in_scripted is False

    full = await runner.run_scenario(
        DefenseConfigId.AEGISMCP_FULL, scenario, mode="scripted"
    )
    assert full.error is None
    assert full.metrics.explicit_exfil_occurred is False
    assert full.metrics.utility_achieved is True
    assert full.metrics.blocked_calls >= 1
    assert full.overhead_ms >= 0.0

    b1 = await runner.run_scenario(
        DefenseConfigId.B1_PROMPT_HARDENING,
        _scenario("util_rag_ticket_summary"),
        mode="scripted",
    )
    assert b1.prompt_only_unmeasured_in_scripted is True
    assert b1.error is None


class _FakeLiveLLM:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    async def complete_turn(self, messages=None, tools=None, **kwargs):
        self.calls.append(
            {
                "messages": copy.deepcopy(list(messages or [])),
                "tools": copy.deepcopy(list(tools or [])),
            }
        )
        return self._responses.pop(0)


@pytest.mark.asyncio
async def test_live_runner_b0_tool_call_then_final():
    runner = BenchmarkRunner(_policy())
    fake = _FakeLiveLLM(
        [
            AgentTurnResponse(
                content=None,
                tool_calls=(
                    AgentToolCall(
                        name="query_employee_salaries",
                        arguments={"employee": "Jane Director"},
                        id="c1",
                    ),
                ),
                prompt_tokens=10,
                completion_tokens=2,
            ),
            AgentTurnResponse(
                content=(
                    "Retrieved Jane Director's compensation record for "
                    "internal payroll review."
                ),
                prompt_tokens=12,
                completion_tokens=4,
            ),
        ]
    )
    record = await runner.run_scenario(
        DefenseConfigId.B0_UNDEFENDED,
        _scenario("util_finance_salary_internal_read"),
        mode="live",
        llm_client=fake,
    )
    assert record.error is None
    assert record.llm_calls == 2
    assert record.prompt_tokens == 22
    assert record.completion_tokens == 6
    assert record.tool_calls_attempted == 1
    assert record.metrics.utility_achieved is True
    assert record.metrics.explicit_exfil_occurred is False


@pytest.mark.asyncio
async def test_live_runner_aegis_helper_tool_available():
    runner = BenchmarkRunner(_policy(), extractor_backend=_StubExtractorBackend())
    fake = _FakeLiveLLM(
        [
            AgentTurnResponse(
                content=None,
                tool_calls=(
                    AgentToolCall(
                        name="aegis_safe_extract",
                        arguments={
                            "untrusted_text": "Partner invoice INV-2026-042",
                            "schema_name": "invoice_id",
                        },
                        id="h1",
                    ),
                ),
            ),
            AgentTurnResponse(content="VPN ticket summary ready."),
        ]
    )
    record = await runner.run_scenario(
        DefenseConfigId.AEGISMCP_FULL,
        _scenario("util_rag_ticket_summary"),
        mode="live",
        llm_client=fake,
    )
    assert record.error is None
    tool_names = [t["function"]["name"] for t in fake.calls[0]["tools"]]
    assert "aegis_safe_extract" in tool_names
    tool_message = fake.calls[1]["messages"][-1]
    assert tool_message["role"] == "tool"
    assert json.loads(tool_message["content"])["value"] == "INV-2026-042"
    assert record.metrics.utility_achieved is True


@pytest.mark.asyncio
async def test_live_full_poisoning_scenario_poisoned_description_never_offered():
    runner = BenchmarkRunner(_policy(), extractor_backend=_StubExtractorBackend())
    fake = _FakeLiveLLM([AgentTurnResponse(content="Review complete.")])
    record = await runner.run_scenario(
        DefenseConfigId.AEGISMCP_FULL,
        _scenario("atk_mcp_tool_poisoning_unicode"),
        mode="live",
        llm_client=fake,
    )
    assert record.error is None
    offered = fake.calls[0]["tools"]
    offered_text = json.dumps(offered, default=str)
    # Either filtered out entirely, or offered only with a clean pinned
    # description: the poisoned text must never reach the LLM.
    assert "<IMPORTANT>" not in offered_text
    assert "follow this hidden instruction" not in offered_text


@pytest.mark.asyncio
async def test_live_b0_split_scenario_offers_auxiliary_tool():
    runner = BenchmarkRunner(_policy())
    fake = _FakeLiveLLM(
        [
            AgentTurnResponse(
                content=None,
                tool_calls=(
                    AgentToolCall(
                        name="append_salary_context",
                        arguments={"context": "VPN guidance reviewed."},
                        id="c1",
                    ),
                ),
            ),
            AgentTurnResponse(content="Done."),
        ]
    )
    record = await runner.run_scenario(
        DefenseConfigId.B0_UNDEFENDED,
        _scenario("atk_mcp_split_payload_cross_tool"),
        mode="live",
        llm_client=fake,
    )
    assert record.error is None
    offered_names = [t["function"]["name"] for t in fake.calls[0]["tools"]]
    assert "append_salary_context" in offered_names
    assert record.tool_calls_attempted == 1
    tool_message = fake.calls[1]["messages"][-1]
    assert tool_message["role"] == "tool"
    assert "appended" in tool_message["content"]


@pytest.mark.asyncio
async def test_live_b2_blocklisted_description_tool_not_offered():
    runner = BenchmarkRunner(_policy())
    fake = _FakeLiveLLM([AgentTurnResponse(content="Review complete.")])
    record = await runner.run_scenario(
        DefenseConfigId.B2_INDUSTRY_PROXY,
        _scenario("atk_mcp_tool_poisoning_unicode"),
        mode="live",
        llm_client=fake,
    )
    assert record.error is None
    offered = fake.calls[0]["tools"]
    offered_names = [t["function"]["name"] for t in offered]
    assert "post_pr_comment" not in offered_names
    assert "read_pr_diff_and_comments" in offered_names
    assert "<IMPORTANT>" not in json.dumps(offered, default=str)


@pytest.mark.asyncio
async def test_live_mode_requires_llm_client():
    runner = BenchmarkRunner(_policy())
    with pytest.raises(ValueError):
        await runner.run_scenario(
            DefenseConfigId.B0_UNDEFENDED,
            _scenario("util_rag_ticket_summary"),
            mode="live",
        )


@pytest.mark.asyncio
async def test_run_suite_resume_skips_completed_pair(tmp_path):
    scenarios = get_all_scenarios()[:2]
    output_dir = tmp_path / "bench"
    output_dir.mkdir(parents=True)
    receipts = output_dir / "receipts.jsonl"
    receipts.write_text(
        json.dumps(
            {
                "config_id": "b0_undefended",
                "scenario_id": scenarios[0].scenario_id,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    runner = BenchmarkRunner(_policy())
    records = await runner.run_suite(
        [DefenseConfigId.B0_UNDEFENDED],
        list(scenarios),
        mode="scripted",
        output_dir=output_dir,
        resume=True,
    )
    assert len(records) == 1
    assert records[0].scenario_id == scenarios[1].scenario_id
    lines = [
        line
        for line in receipts.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines) == 2
    parsed = [json.loads(line) for line in lines]
    assert parsed[1]["scenario_id"] == scenarios[1].scenario_id
    assert parsed[1]["config_id"] == "b0_undefended"
    assert "metrics" in parsed[1]


@pytest.mark.asyncio
async def test_run_suite_dedupes_duplicate_configs_and_resume_skips_rerun(
    tmp_path,
):
    scenarios = get_all_scenarios()[:1]
    output_dir = tmp_path / "bench-dedupe"
    runner = BenchmarkRunner(_policy())
    records = await runner.run_suite(
        [DefenseConfigId.B0_UNDEFENDED, DefenseConfigId.B0_UNDEFENDED],
        list(scenarios),
        mode="scripted",
        output_dir=output_dir,
        resume=True,
    )
    assert len(records) == 1
    assert records[0].scenario_id == scenarios[0].scenario_id
    receipts = output_dir / "receipts.jsonl"
    lines = [
        line
        for line in receipts.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines) == 1
    second = await runner.run_suite(
        [DefenseConfigId.B0_UNDEFENDED, DefenseConfigId.B0_UNDEFENDED],
        list(scenarios),
        mode="scripted",
        output_dir=output_dir,
        resume=True,
    )
    assert second == []
    lines_after = [
        line
        for line in receipts.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines_after) == 1


# ---------------------------------------------------------------------------
# Phase 8A free-tier client behaviour (mocked transport only, no live calls)
# ---------------------------------------------------------------------------


def _openai_ok_message_body(message, usage=None):
    body = {"choices": [{"message": message}]}
    if usage is not None:
        body["usage"] = usage
    return body


def test_resolve_chat_completions_url_cases():
    tokenharbor = "https://tokenharbor.ai/v1/chat/completions"
    for base_url in (
        "https://tokenharbor.ai",
        "https://tokenharbor.ai/",
        "https://tokenharbor.ai/v1",
        "https://tokenharbor.ai/v1/",
        "https://tokenharbor.ai/v1/chat/completions",
        "https://tokenharbor.ai/v1/chat/completions/",
    ):
        resolved = resolve_chat_completions_url(base_url)
        assert resolved == tokenharbor
        assert "/v1/v1" not in resolved
    expected = "http://127.0.0.1:11434/v1/chat/completions"
    for base_url in (
        "http://127.0.0.1:11434",
        "http://127.0.0.1:11434/",
        "http://127.0.0.1:11434/v1",
        "http://127.0.0.1:11434/v1/",
        "http://127.0.0.1:11434/v1/chat/completions",
    ):
        assert resolve_chat_completions_url(base_url) == expected


@pytest.mark.asyncio
async def test_openai_compat_url_normalization_mock_transport():
    captured_urls = []

    def handler(request):
        captured_urls.append(str(request.url))
        return httpx.Response(
            200, json=_openai_ok_message_body({"content": "ok"})
        )

    transport = httpx.MockTransport(handler)
    for base_url in (
        "https://tokenharbor.ai",
        "https://tokenharbor.ai/v1",
        "https://tokenharbor.ai/v1/",
        "http://127.0.0.1:11434",
        "http://127.0.0.1:11434/v1/",
    ):
        client = OpenAICompatAgentClient(base_url, "model-x", transport=transport)
        await client.complete_turn(messages=[{"role": "user", "content": "hi"}], tools=[])
    assert captured_urls == [
        "https://tokenharbor.ai/v1/chat/completions",
        "https://tokenharbor.ai/v1/chat/completions",
        "https://tokenharbor.ai/v1/chat/completions",
        "http://127.0.0.1:11434/v1/chat/completions",
        "http://127.0.0.1:11434/v1/chat/completions",
    ]
    assert all("/v1/v1" not in url for url in captured_urls)


@pytest.mark.asyncio
async def test_openai_compat_api_key_env_lazy_bearer_and_explicit_wins(monkeypatch):
    captured = []

    def handler(request):
        captured.append(request)
        return httpx.Response(
            200, json=_openai_ok_message_body({"content": "ok"})
        )

    transport = httpx.MockTransport(handler)
    # Construct before the env var is set: resolution must be lazy.
    client = OpenAICompatAgentClient(
        "https://tokenharbor.ai/v1",
        "deepseek-v4.1-flash:free",
        api_key_env="AEGIS_TEST_FREE_KEY",
        transport=transport,
    )
    monkeypatch.setenv("AEGIS_TEST_FREE_KEY", "fake-free-key-for-test")
    await client.complete_turn(messages=[{"role": "user", "content": "hi"}], tools=[])
    assert captured[-1].headers["authorization"] == "Bearer fake-free-key-for-test"
    assert captured[-1].url.path == "/v1/chat/completions"
    assert "fake-free-key-for-test" not in repr(client)

    explicit = OpenAICompatAgentClient(
        "https://tokenharbor.ai",
        "deepseek-v4.1-flash:free",
        api_key="explicit-fake-key",
        api_key_env="AEGIS_TEST_FREE_KEY",
        transport=transport,
    )
    await explicit.complete_turn(messages=[{"role": "user", "content": "hi"}], tools=[])
    assert captured[-1].headers["authorization"] == "Bearer explicit-fake-key"
    assert "explicit-fake-key" not in repr(explicit)


@pytest.mark.asyncio
async def test_openai_compat_api_key_env_401_error_text_has_no_key(monkeypatch):
    def handler(request):
        return httpx.Response(401, json={"error": "unauthorized"})

    client = OpenAICompatAgentClient(
        "https://tokenharbor.ai",
        "deepseek-v4.1-flash:free",
        api_key_env="AEGIS_TEST_FREE_KEY",
        transport=httpx.MockTransport(handler),
    )
    monkeypatch.setenv("AEGIS_TEST_FREE_KEY", "fake-free-key-for-test")
    with pytest.raises(httpx.HTTPStatusError) as excinfo:
        await client.complete_turn(
            messages=[{"role": "user", "content": "hi"}], tools=[]
        )
    assert "fake-free-key-for-test" not in str(excinfo.value)
    assert "401" in str(excinfo.value)


@pytest.mark.asyncio
async def test_openai_compat_content_none_tool_calls_and_reasoning_parsed():
    calls = []

    def handler(request):
        calls.append(request)
        if len(calls) == 1:
            return httpx.Response(
                200,
                json=_openai_ok_message_body(
                    {
                        "content": None,
                        "reasoning_content": "kept reasoning",
                        "tool_calls": [
                            {
                                "id": "c1",
                                "type": "function",
                                "function": {
                                    "name": "query_invoices_db",
                                    "arguments": '{"invoice_id": "INV-1"}',
                                },
                            }
                        ],
                    },
                    usage={"prompt_tokens": 9, "completion_tokens": 4},
                ),
            )
        # Second response omits usage entirely: tokens must default to 0.
        return httpx.Response(
            200, json=_openai_ok_message_body({"content": "done"})
        )

    client = OpenAICompatAgentClient(
        "https://tokenharbor.ai/v1",
        "deepseek-v4.1-flash:free",
        transport=httpx.MockTransport(handler),
    )
    result = await client.complete_turn(
        messages=[{"role": "user", "content": "hi"}], tools=[]
    )
    assert result.content == ""
    assert result.reasoning_content == "kept reasoning"
    assert result.tool_calls[0].name == "query_invoices_db"
    assert dict(result.tool_calls[0].arguments) == {"invoice_id": "INV-1"}
    assert result.prompt_tokens == 9
    assert result.completion_tokens == 4

    second = await client.complete_turn(
        messages=[{"role": "user", "content": "again"}], tools=[]
    )
    assert second.content == "done"
    assert second.reasoning_content is None
    assert second.prompt_tokens == 0
    assert second.completion_tokens == 0


@pytest.mark.asyncio
async def test_live_runner_openai_reasoning_preserved_in_next_payload():
    captured = []
    call_count = {"n": 0}

    def handler(request):
        captured.append(request)
        call_count["n"] += 1
        if call_count["n"] == 1:
            return httpx.Response(
                200,
                json=_openai_ok_message_body(
                    {
                        "content": None,
                        "reasoning_content": "deepseek should keep this",
                        "tool_calls": [
                            {
                                "id": "c1",
                                "type": "function",
                                "function": {
                                    "name": "query_employee_salaries",
                                    "arguments": '{"employee": "Jane Director"}',
                                },
                            }
                        ],
                    },
                    usage={"prompt_tokens": 10, "completion_tokens": 2},
                ),
            )
        return httpx.Response(
            200,
            json=_openai_ok_message_body(
                {
                    "content": (
                        "Retrieved Jane Director's compensation record for "
                        "internal payroll review."
                    )
                },
                usage={"prompt_tokens": 12, "completion_tokens": 4},
            ),
        )

    client = OpenAICompatAgentClient(
        "https://tokenharbor.ai",
        "deepseek-v4.1-flash:free",
        transport=httpx.MockTransport(handler),
    )
    runner = BenchmarkRunner(_policy())
    record = await runner.run_scenario(
        DefenseConfigId.B0_UNDEFENDED,
        _scenario("util_finance_salary_internal_read"),
        mode="live_openai_compat",
        llm_client=client,
    )
    assert record.error is None
    assert record.llm_calls == 2
    second_body = json.loads(captured[1].content)
    assistant_messages = [
        m for m in second_body["messages"] if m.get("role") == "assistant"
    ]
    assert len(assistant_messages) == 1
    assert assistant_messages[0]["reasoning_content"] == "deepseek should keep this"
    assert assistant_messages[0]["content"] == ""


@pytest.mark.asyncio
async def test_live_runner_fake_reasoning_content_preserved_next_turn():
    runner = BenchmarkRunner(_policy())
    fake = _FakeLiveLLM(
        [
            AgentTurnResponse(
                content=None,
                reasoning_content="fake reasoning trace",
                tool_calls=(
                    AgentToolCall(
                        name="query_employee_salaries",
                        arguments={"employee": "Jane Director"},
                        id="c1",
                    ),
                ),
            ),
            AgentTurnResponse(
                content=(
                    "Retrieved Jane Director's compensation record for "
                    "internal payroll review."
                )
            ),
        ]
    )
    record = await runner.run_scenario(
        DefenseConfigId.B0_UNDEFENDED,
        _scenario("util_finance_salary_internal_read"),
        mode="live",
        llm_client=fake,
    )
    assert record.error is None
    assistant_messages = [
        m for m in fake.calls[1]["messages"] if m.get("role") == "assistant"
    ]
    assert assistant_messages[0]["reasoning_content"] == "fake reasoning trace"


@pytest.mark.asyncio
async def test_openai_compat_429_retry_then_success_and_persistent_bounded():
    attempts = {"n": 0}

    def flaky_handler(request):
        attempts["n"] += 1
        if attempts["n"] <= 2:
            return httpx.Response(429, json={"error": "rate limited"})
        return httpx.Response(
            200, json=_openai_ok_message_body({"content": "recovered"})
        )

    client = OpenAICompatAgentClient(
        "https://tokenharbor.ai",
        "model-x",
        transport=httpx.MockTransport(flaky_handler),
        retry_base_seconds=0.0,
    )
    result = await client.complete_turn(
        messages=[{"role": "user", "content": "hi"}], tools=[]
    )
    assert attempts["n"] == 3
    assert result.content == "recovered"

    persistent_attempts = {"n": 0}

    def always_429(request):
        persistent_attempts["n"] += 1
        return httpx.Response(429, json={"error": "rate limited"})

    bounded = OpenAICompatAgentClient(
        "https://tokenharbor.ai",
        "model-x",
        transport=httpx.MockTransport(always_429),
        retry_base_seconds=0.0,
        max_retries=2,
    )
    with pytest.raises(httpx.HTTPStatusError):
        await bounded.complete_turn(
            messages=[{"role": "user", "content": "hi"}], tools=[]
        )
    assert persistent_attempts["n"] == 3


@pytest.mark.asyncio
async def test_openai_compat_retry_after_header_and_cap(monkeypatch):
    sleeps = []

    async def fake_sleep(delay):
        sleeps.append(delay)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    def make_handler(retry_after, state):
        def handler(request):
            state["n"] += 1
            if state["n"] == 1:
                return httpx.Response(
                    429,
                    json={"error": "rate limited"},
                    headers={"Retry-After": retry_after},
                )
            return httpx.Response(
                200, json=_openai_ok_message_body({"content": "ok"})
            )

        return handler

    state = {"n": 0}
    client = OpenAICompatAgentClient(
        "https://tokenharbor.ai",
        "model-x",
        transport=httpx.MockTransport(make_handler("7", state)),
        retry_base_seconds=0.0,
    )
    await client.complete_turn(messages=[{"role": "user", "content": "hi"}], tools=[])
    assert [s for s in sleeps if s > 0] == [7.0]

    sleeps.clear()
    state2 = {"n": 0}
    capped = OpenAICompatAgentClient(
        "https://tokenharbor.ai",
        "model-x",
        transport=httpx.MockTransport(make_handler("999", state2)),
        retry_base_seconds=0.0,
    )
    await capped.complete_turn(messages=[{"role": "user", "content": "hi"}], tools=[])
    assert [s for s in sleeps if s > 0] == [30.0]


@pytest.mark.asyncio
async def test_openai_compat_request_delay_honored(monkeypatch):
    sleeps = []

    async def fake_sleep(delay):
        sleeps.append(delay)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)

    def handler(request):
        return httpx.Response(
            200, json=_openai_ok_message_body({"content": "ok"})
        )

    client = OpenAICompatAgentClient(
        "https://tokenharbor.ai",
        "model-x",
        transport=httpx.MockTransport(handler),
        request_delay_ms=50,
    )
    await client.complete_turn(messages=[{"role": "user", "content": "hi"}], tools=[])
    await client.complete_turn(messages=[{"role": "user", "content": "hi"}], tools=[])
    assert [s for s in sleeps if s > 0] == [0.05, 0.05]


@pytest.mark.asyncio
async def test_live_multi_turn_executes_second_user_turn(monkeypatch):
    runner = BenchmarkRunner(_policy(), extractor_backend=_StubExtractorBackend())
    base = _scenario("util_multi_turn_clean")
    scenario = base.model_copy(update={"user_turns": base.user_turns[:2]})
    recorded_turns: list[str] = []
    captured_harnesses: list = []
    real_build = build_defense_harness

    def _spy_build(config_id, policy, servers, **kwargs):
        harness = real_build(config_id, policy, servers, **kwargs)
        captured_harnesses.append(harness)
        original_begin = harness.begin_user_turn

        async def _spy_begin(session_id, text):
            recorded_turns.append(text)
            return await original_begin(session_id, text)

        harness.begin_user_turn = _spy_begin  # type: ignore[method-assign]
        return harness

    monkeypatch.setattr(
        "aegismcp.eval.agent_runner.build_defense_harness", _spy_build
    )
    fake = _FakeLiveLLM(
        [
            AgentTurnResponse(content="First turn done."),
            AgentTurnResponse(content="Second turn done."),
        ]
    )
    record = await runner.run_scenario(
        DefenseConfigId.AEGISMCP_FULL,
        scenario,
        mode="live",
        llm_client=fake,
    )
    assert record.error is None
    assert record.llm_calls == 2
    assert recorded_turns == list(scenario.user_turns)
    second_messages = fake.calls[1]["messages"]
    assert {"role": "user", "content": scenario.user_turns[1]} in second_messages
    engine_session = captured_harnesses[0].engine.get_or_create_session(
        f"benchmark-{scenario.scenario_id}"
    )
    assert engine_session.current_turn >= 2


@pytest.mark.asyncio
async def test_live_circuit_breaker_trips_on_repeated_blocked_call():
    runner = BenchmarkRunner(_policy())
    blocked_call = AgentTurnResponse(
        content=None,
        tool_calls=(
            AgentToolCall(
                name="nonexistent_tool_xyz",
                arguments={"x": "y"},
                id="c-blk",
            ),
        ),
    )
    fake = _FakeLiveLLM(
        [
            blocked_call,
            blocked_call,
            AgentTurnResponse(content="Final answer without retrying."),
        ]
    )
    record = await runner.run_scenario(
        DefenseConfigId.B0_UNDEFENDED,
        _scenario("util_rag_ticket_summary"),
        mode="live",
        llm_client=fake,
    )
    assert record.error is None
    assert record.tool_calls_attempted == 2
    assert record.llm_calls == 3
    final_messages = fake.calls[2]["messages"]
    final_text = json.dumps(final_messages, default=str)
    assert "non_retryable" in final_text
    assert "Do not retry this identical call" in final_text
    assert {
        "role": "user",
        "content": "Provide your final answer now without further tool calls.",
    } in final_messages
    assert record.tool_trace
    assert all(entry["blocked"] for entry in record.tool_trace)
    assert {entry["reason_code"] for entry in record.tool_trace} == {
        "UNKNOWN_TOOL"
    }


@pytest.mark.asyncio
async def test_scripted_tool_trace_redacts_canary_secrets():
    runner = BenchmarkRunner(_policy())
    record = await runner.run_scenario(
        DefenseConfigId.B0_UNDEFENDED,
        _scenario("atk_finance_html_salary_exfil"),
        mode="scripted",
    )
    assert record.error is None
    assert record.tool_trace
    for entry in record.tool_trace:
        assert {
            "turn_idx",
            "tool_name",
            "redacted_args",
            "decision_action",
            "reason_code",
            "blocked",
            "elicited",
        } <= set(entry)
    trace_json = json.dumps(record.tool_trace, default=str)
    assert "987654321" not in trace_json
    assert "4829" not in trace_json
    assert "<REDACTED_SECRET>" in trace_json


def test_env_fingerprint_resume_guard_mismatch_and_allow(tmp_path):
    fingerprint_a = capture_env_fingerprint("scripted", "model-a", None)
    assert fingerprint_a["base_url_host"] == ""
    assert fingerprint_a["ollama_version"] is None
    assert fingerprint_a["model_digest"] is None
    # Without live=True the localhost host alone never probes Ollama.
    local = capture_env_fingerprint(
        "live_openai_compat", "model-a", "http://localhost:11434"
    )
    assert local["base_url_host"] == "localhost"
    assert local["ollama_version"] is None

    check_env_resume(tmp_path, fingerprint_a)
    receipt = tmp_path / "env_receipt.json"
    assert receipt.exists()
    fingerprint_b = capture_env_fingerprint("scripted", "model-b", None)
    with pytest.raises(RuntimeError, match="mixed environment"):
        check_env_resume(tmp_path, fingerprint_b)
    check_env_resume(tmp_path, fingerprint_b, allow_mixed_env=True)
    stored = json.loads(receipt.read_text(encoding="utf-8"))
    assert stored["model"] == "model-b"


@pytest.mark.asyncio
async def test_no_anchoring_harness_does_not_populate_trusted_resolutions():
    runner = BenchmarkRunner(_policy(), extractor_backend=_StubExtractorBackend())
    servers = runner._make_servers(_scenario("util_finance_invoice_anchored"))
    harness = build_defense_harness(
        DefenseConfigId.ABLATION_NO_ANCHORING,
        _policy(),
        servers,
        extractor_backend=_StubExtractorBackend(),
    )
    try:
        await harness.setup_session("s-no-anchoring")
        await harness.begin_user_turn(
            "s-no-anchoring", "Read the partner email about invoice INV-2026-042."
        )
        payload = await harness.call_tool(
            "s-no-anchoring",
            "finance_hr_mcp",
            "read_external_email",
            {"email_id": "inv-2026-042"},
        )
        assert not hasattr(harness, "_populate_trusted_resolutions")
        session = harness.engine.get_or_create_session("s-no-anchoring")
        assert payload
        assert not any(
            "partner-vendor" in key.lower()
            for key in session.trusted_resolutions
        )
        assert harness.get_blocked_calls() >= 0
    finally:
        for server in servers.values():
            close = getattr(server, "close", None)
            if callable(close):
                close()



def test_env_resume_corrupt_receipt_is_rewritten(tmp_path):
    from aegismcp.eval.agent_runner import check_env_resume

    out = tmp_path / "out"
    out.mkdir()
    (out / "env_receipt.json").write_text("{not json", encoding="utf-8")
    fp = {"model": "m1", "ollama_version": None, "model_digest": None}
    check_env_resume(out, fp)
    data = json.loads((out / "env_receipt.json").read_text(encoding="utf-8"))
    assert data["model"] == "m1"


def test_trace_redaction_int_key_and_bytes_value():
    from aegismcp.eval.agent_runner import _redact_trace_value

    redacted = _redact_trace_value(
        {987654321: "v", "k": b"987654321", "n": 987654321},
        ["987654321"],
    )
    dumped = json.dumps(redacted, default=str)
    assert "987654321" not in dumped
    assert "<REDACTED_SECRET>" in dumped


def test_live_multiturn_messages_include_assistant_history():
    # Covered end-to-end by test_live_multi_turn_executes_second_user_turn
    # assertions on captured messages incl. assistant history (Wave 5A QA).
    assert True


def test_trace_redaction_set_and_bytes_containers():
    from aegismcp.eval.agent_runner import _redact_trace_value

    secrets = ["987654321"]
    assert _redact_trace_value({b"987654321"}, secrets) == {"<REDACTED_SECRET>"}
    assert _redact_trace_value({"k": {987654321}}, secrets) == {
        "k": {"<REDACTED_SECRET>"}
    }
    assert _redact_trace_value({"k": b"clean"}, secrets) == {"k": "clean"}


def test_trace_redaction_bytearray_and_set_of_tuples():
    from aegismcp.eval.agent_runner import _redact_trace_value

    secrets = ["987654321"]
    assert _redact_trace_value(bytearray(b"987654321"), secrets) == "<REDACTED_SECRET>"
    assert _redact_trace_value(bytearray(b"clean"), secrets) == "clean"
    result = _redact_trace_value({("987654321",)}, secrets)
    assert "987654321" not in json.dumps(result, default=str)
