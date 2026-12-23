"""Runs inside the sandbox. Reads a JSON job from standard input and executes it.

The limited builtins and the import guard give clear error messages and catch
honest mistakes. They are NOT the security boundary, because Python code can
reach the real builtins from inside. The boundary is isolation.py.
"""

import builtins
import json
import sys

job = json.loads(sys.stdin.buffer.read())
allowed = frozenset(job["allowed_modules"])
real_import = builtins.__import__


def guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level != 0 or name.partition(".")[0] not in allowed:
        raise ImportError(f"module '{name}' is not available in the sandbox")
    return real_import(name, globals, locals, fromlist, level)


safe = {name: getattr(builtins, name) for name in job["allowed_builtins"] if hasattr(builtins, name)}
for name, value in vars(builtins).items():
    # Every ordinary exception, so that try/except works.
    if isinstance(value, type) and issubclass(value, BaseException):
        safe[name] = value
safe.update(
    __build_class__=builtins.__build_class__,
    __import__=guarded_import,
    __name__="__sandbox__",
)
namespace = {"__builtins__": safe, "__name__": "__sandbox__"}

try:
    if job["mode"] == "eval":
        result = eval(job["code"], namespace)
        if result is not None:
            print(repr(result))
    else:
        exec(compile(job["code"], "<sandbox>", "exec"), namespace)
except NameError as e:
    if e.name in vars(builtins):
        print(f"SecurityError: '{e.name}' is not available in the sandbox", file=sys.stderr)
    else:
        print(f"NameError: {e}", file=sys.stderr)
    sys.exit(1)
except Exception as e:
    print(f"{type(e).__name__}: {e}", file=sys.stderr)
    sys.exit(1)
