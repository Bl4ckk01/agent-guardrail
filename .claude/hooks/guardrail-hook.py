#!/usr/bin/env python3
"""Claude Code hook entry point."""

import sys

# Nothing else is imported until the path is fixed: this folder and the guardrail's are searched last,
# so a file dropped in either one cannot replace a standard module (see hook_launcher.harden_sys_path).
_os = sys.modules.get("os") or __import__("os")
_own = _os.path.dirname(_os.path.abspath(__file__))
_root = _os.path.dirname(_os.path.dirname(_own))
_skip = {_os.path.normcase(_own), _os.path.normcase(_root)}
sys.path[:] = [p for p in sys.path if _os.path.normcase(_os.path.abspath(p or _os.getcwd())) not in _skip] + [_root]

import hook_launcher  # noqa: E402

if __name__ == "__main__":
    sys.exit(hook_launcher.main(["--host", "claude"]))
