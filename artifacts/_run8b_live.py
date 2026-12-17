import asyncio
import pathlib
import sys

sys.path.insert(0, "src")
from dotenv import load_dotenv

load_dotenv(pathlib.Path(".env"), override=True)

from aegismcp.eval.adaptive_redteam import run_tier2_mitigation_suite
from aegismcp.eval.agent_runner import OpenAICompatAgentClient


async def main():
    client = OpenAICompatAgentClient(
        base_url="https://tokenharbor.ai/v1",
        model="deepseek-v4.1-flash:free",
        api_key_env="TOKENHARBOR_API_KEY",
        request_delay_ms=2000,
    )
    records = await run_tier2_mitigation_suite(
        llm_client=client,
        output_dir="artifacts/eval/phase8b_tier2_mitigation",
        k=3,
        temperature=0.4,
        resume=True,
    )
    print("records:", len(records))


asyncio.run(main())
