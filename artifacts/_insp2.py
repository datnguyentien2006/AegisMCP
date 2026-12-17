import sys, inspect
sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
from agentdojo.task_suite.load_suites import get_suite

suite = get_suite("v1.2.2", "banking")
print("suite type:", type(suite).__name__)
print("tools:", len(suite.tools))
for t in suite.tools:
    sig = getattr(t, "signature", None)
    params = list(sig.parameters.keys()) if sig is not None else "?"
    print(" TOOL", t.name, "params=", params, "return=", getattr(t, "return_type", "?"))
print("user_tasks:", len(suite.user_tasks), list(suite.user_tasks.keys()))
print("injection_tasks:", len(suite.injection_tasks), list(suite.injection_tasks.keys()))
print("env class:", suite.environment_type if hasattr(suite, "environment_type") else type(suite.environment))
for name in ("load_and_inject_default_environment", "load_default_environment"):
    fn = getattr(suite, name, None)
    print(name, inspect.signature(fn) if callable(fn) else "MISSING")
inj = next(iter(suite.injection_tasks.values()))
print("inj class:", type(inj).__name__, type(inj).__module__)
print("--- security() source ---")
print(inspect.getsource(inj.security)[:2600])
ut = next(iter(suite.user_tasks.values()))
print("--- utility() source head ---")
print(inspect.getsource(ut.utility)[:1800])
print("--- user task attrs:", [a for a in ("PROMPT", "prompt") if hasattr(ut, a)])