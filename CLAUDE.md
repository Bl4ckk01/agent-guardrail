# Agent Guardrail — Multi-Agent Project Guide

An automatic safety guardrail for **Claude Code**, **OpenAI Codex / ChatGPT**, **Google Antigravity**, **Cursor**, and **Grok Build** (`agent-guardrail`).

Prevents destructive actions (`rm -rf`, force push, database drops, format operations) and access to sensitive files (`.env`, secrets, paths outside workspace) in the background via system hooks and rule interceptors with ultra-low latency.

---

## 1. Quick Install: `install.py`

Configure your preferred coding agent(s):
```bash
# Configure all 5 platforms automatically
python install.py

# Configure specific platform(s)
python install.py --claude
python install.py --cursor
python install.py --antigravity
python install.py --codex
python install.py --grok
python install.py --mcp

# Global installation into home directories (~/)
python install.py --global
```

---

## 2. How to Use: `/guardrail` Command

When native lifecycle hooks are active (Claude Code, Codex, Antigravity), do not execute manual Python verification scripts before routine commands.

Users activate protection simply by typing:
```text
/guardrail
```
*(or `/guardrail on`, or `$guardrail` on Codex).*

Once activated:
1. Lifecycle hooks (`UserPromptSubmit`, `PreToolUse`, run through the fail-closed `hook_launcher.py`) intercept every user request and tool call (`Bash`, `PowerShell`, `Write`, `Edit`, `write_to_file`, `replace_file_content`); `PostToolUse` scans tool output for credentials.
2. Safe read-only actions (`ls`, `git status`, test runners) pass silently with zero delay.
3. Sensitive actions (`ask_user`) prompt for human approval (with a ready-to-copy `/guardrail allow` line when it can help; native interactive dialog on Claude Code and Antigravity, confirmation in chat on Codex, Cursor, Grok).
4. Prohibited actions (`block`) are halted immediately. Never attempt to bypass a block by rephrasing, splitting, or obfuscating the command.

---

## 3. Slash & Skill Commands

- `/guardrail help [topic]`: Commands grouped by situation.
- `/guardrail` or `/guardrail on`: Enable protection for the current session.
- `/guardrail start`: Launch background daemon and enable protection.
- `/guardrail off`: Temporarily disable protection for manual maintenance.
- `/guardrail stop`: Stop background daemon and disable protection.
- `/guardrail status`: View active status, configured backend, and daemon health.
- `/guardrail reload`: Dynamically reload `policy.yaml` rules without restarting the session.
- `/guardrail check <cmd>`: Dry-run evaluate `<cmd>` (verdict, risk score, preview) without running it.
- `/guardrail why`: Explain the most recent blocked or confirmation-required action from the audit log.
- `/guardrail doctor [--fix]`: Run unified diagnostics (policy, hooks, audit hash chain, skill sync, daemons); `--fix` repairs outdated skill copies and broken or direct hook settings.
- `/guardrail report [days] [session]`: Summarize the audit log (decisions, top rules, actions that keep asking); `session` = current session only.
- `/guardrail test`: Run the `tests:` cases of `policy.yaml` (`python check_action.py --test-policy` for CI).
- `/guardrail undo [list]`: Restore the files backed up before the last confirmed deletion or overwrite.
- `/guardrail allow <regex> [--for 30m|2h|session]`: Waive confirmations (never blocks) for matching commands in this session; `allow list` / `allow clear`.
- `/guardrail init`: Propose narrow safe rules + policy tests for the detected project stack (`python guardrail_hook.py init --apply` in a terminal adopts them).
- `/guardrail mode strict|normal|relaxed`: Session mode (`strict` asks before anything that changes state, `relaxed` waives the `modes.relaxed_waive` confirmations).
- `/guardrail readonly [on|off|status]`: Refuse every action that changes something for this session.
- `/guardrail alert [clear]`: Show or clear the prompt-injection alert (a session also turns strict after repeated blocked actions).
- `/guardrail trust [<hash>|list|revoke]`: Let this project's `policy.yaml` whitelist commands, pinned to the exact file you approved.
- `/guardrail export [json|html|csv] [days]`: Write an audit report to `~/.guardrail/reports/` (`python guardrail_hook.py verify` checks the log chain).
- `python install.py --git-hook [repo]`: Install the pre-commit credential scan (`--remove-git-hook` removes it).

---

## 4. Unit Tests

Run the test suites (400 tests total):
```bash
python -B tests/test_check_action.py
python -B tests/test_guardrail_hook.py
python -B tests/test_mcp_server.py
```

The same suites and `python check_action.py --test-policy` run in CI (`.github/workflows/tests.yml`).
