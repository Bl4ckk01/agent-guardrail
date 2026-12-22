#!/usr/bin/env python3
"""Fail-closed entry point for the agents' lifecycle hooks.

Agents treat a hook that crashes, exits without a verdict or outlasts its timeout as a non-blocking
error and run the tool call anyway. This launcher uses only the standard library and makes each of
those cases ask for confirmation (Claude Code, Antigravity) or deny (Codex), with the reason:

- guardrail_hook.py cannot be imported or raises (syntax error, missing dependency, broken install);
- a file next to the guardrail shadows a standard module (uuid.py, json.py...): the guardrail's folder
  is searched last, so the real module always wins;
- the check of a tool call takes too long or ends without a verdict: it runs in a worker process that
  the launcher stops after GUARDRAIL_HOOK_DEADLINE_SECS (default 10 s).

Usage (hook command):  python hook_launcher.py --host claude|codex|antigravity
"""

# No `from __future__` import here: it is a real import, and nothing may be imported before the path is fixed.
import sys


def harden_sys_path(script_file):
    """Search the guardrail's own folder last, so a file dropped next to it cannot replace a module.

    Python puts the script's folder first on sys.path: an `uuid.py` written there by an agent would be
    imported instead of the standard one and could end the hook before it answers.
    """
    os = sys.modules.get("os")  # loaded by the interpreter itself, before the script folder is on the path
    if os is None:
        import os
    here = os.path.dirname(os.path.abspath(script_file))

    def _is_here(entry):
        try:
            return os.path.normcase(os.path.abspath(entry or os.getcwd())) == os.path.normcase(here)
        except (OSError, TypeError, ValueError):
            return False

    sys.path[:] = [p for p in sys.path if not _is_here(p)] + [here]
    return here


HERE = harden_sys_path(__file__)

import json  # noqa: E402
import os  # noqa: E402

ICON = "\U0001F6E1️"
_ASK_HOSTS = ("claude", "antigravity", "agy", "gemini")
DEADLINE_SECS = 10.0
_MAX_DEADLINE_SECS = 50.0  # below the agents' own hook timeout: past it, the tool call runs unchecked
_VERDICT_MARK = "\x1eguardrail-worker-exit:"  # written last by the worker: its absence means "no verdict"


def fail_closed(raw, host, reason):
    """(stdout JSON, exit code) for an event the guardrail could not evaluate."""
    message = f"{ICON} Guardrail could not check this action ({reason}). Confirm only if you trust it, and run /guardrail doctor."
    try:
        event = json.loads(raw) if raw.strip() else {}
    except ValueError:
        event = None
    if not isinstance(event, dict):
        # Unreadable input: exit code 2 makes the agent stop and show stderr
        sys.stderr.write(message + "\n")
        return None, 2
    name = str(event.get("hook_event_name") or ("PreToolUse" if ("tool_name" in event or "toolCall" in event) else ""))
    if name == "PreToolUse" or "toolCall" in event:
        if host in ("antigravity", "agy", "gemini"):
            return {"decision": "ask", "reason": message}, 0
        decision = "ask" if host in _ASK_HOSTS else "deny"
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                       "permissionDecisionReason": message}}, 0
    if name == "UserPromptSubmit" and host == "claude":
        return {"systemMessage": message}, 0
    return None, 0


def _emit(out, code):
    if out is not None:
        sys.stdout.buffer.write(json.dumps(out, ensure_ascii=False).encode("utf-8"))
        sys.stdout.buffer.flush()
    return code


def deadline_secs():
    try:
        value = float(os.environ.get("GUARDRAIL_HOOK_DEADLINE_SECS", ""))
    except ValueError:
        return DEADLINE_SECS
    return min(value, _MAX_DEADLINE_SECS) if value > 0 else DEADLINE_SECS


def _is_tool_check(raw):
    """True for a PreToolUse event: the only one whose missing answer lets an action through."""
    try:
        event = json.loads(raw) if raw.strip() else {}
    except ValueError:
        return False
    if not isinstance(event, dict):
        return False
    name = str(event.get("hook_event_name") or "")
    return name == "PreToolUse" or (not name and ("tool_name" in event or "toolCall" in event))


def run_inline(raw, host):
    """Evaluate the event in this process; any load or runtime failure fails closed."""
    try:
        import guardrail_hook
    except BaseException as exc:  # noqa: BLE001 - any load failure must fail closed
        return _emit(*fail_closed(raw, host, f"guardrail failed to load: {type(exc).__name__}: {exc}"))
    try:
        return guardrail_hook.run_hook(raw, host)
    except BaseException as exc:  # noqa: BLE001
        return _emit(*fail_closed(raw, host, f"internal error: {type(exc).__name__}: {exc}"))


def run_worker(raw, host):
    code = run_inline(raw, host)
    sys.stdout.flush()
    sys.stdout.buffer.write(f"{_VERDICT_MARK}{code}".encode("utf-8"))
    sys.stdout.buffer.flush()
    return 0


def supervise(raw, host, script=None, timeout=None):
    """Check a tool call in a worker process; no verdict within the deadline asks instead of passing.

    A regular expression that backtracks forever holds the interpreter lock, so the limit cannot be
    enforced from a thread of the same process.
    """
    import subprocess
    limit = timeout if timeout is not None else deadline_secs()
    cmd = [sys.executable, script or os.path.join(HERE, "hook_launcher.py"), "--worker", "--host", host]
    try:
        proc = subprocess.run(cmd, input=raw.encode("utf-8"), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=limit)
    except subprocess.TimeoutExpired:
        return _emit(*fail_closed(raw, host, f"the check took longer than {limit:g} s"))
    except OSError:
        return run_inline(raw, host)  # no second process available: still evaluated, without the time limit
    sys.stderr.buffer.write(proc.stderr)
    body, mark, tail = proc.stdout.decode("utf-8", errors="replace").rpartition(_VERDICT_MARK)
    if not mark or not tail.strip().lstrip("-").isdigit():
        return _emit(*fail_closed(raw, host, f"the check ended without a verdict (exit code {proc.returncode})"))
    sys.stdout.buffer.write(body.encode("utf-8"))
    sys.stdout.buffer.flush()
    return int(tail.strip())


def main(argv):
    host = argv[argv.index("--host") + 1].lower() if "--host" in argv[:-1] else "codex"
    raw = sys.stdin.buffer.read().decode("utf-8-sig", errors="replace")  # tolerate a BOM some shells add
    if "--worker" in argv:
        return run_worker(raw, host)
    if _is_tool_check(raw):
        return supervise(raw, host)
    return run_inline(raw, host)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
