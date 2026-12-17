import sys, inspect
sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
import agentdojo.task_suite.load_suites as ls

print("module members:", [n for n in dir(ls) if not n.startswith("_")])
for name in dir(ls):
    obj = getattr(ls, name)
    if callable(obj) and getattr(obj, "__module__", "") == ls.__name__:
        try:
            print("FN", name, inspect.signature(obj))
        except Exception as e:
            print("FN", name, "sigerr", e)
print("---source head---")
src = inspect.getsource(ls)
print(src[:2600])