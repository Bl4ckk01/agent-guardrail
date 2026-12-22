#!/usr/bin/env python3
"""Multi-tier safety guardrail for Claude Code, OpenAI Codex, Antigravity, Cursor, and Grok.

Backends:
  - Rules (default): deterministic regex & path policies (< 0.1ms, zero models needed)
  - D1: local Liquid AI d1-3B model via llama-server (port 8800)
  - CLM: local contrastive embedding model via clm-serve (port 8700)
  - Jev: cloud decision API (TypeSafe AI)

Usage:
  python check_action.py "<action description or command>"
"""

from __future__ import annotations

import base64
import copy
import json
import os
import re
import shlex
import sys
import time
import unicodedata
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# --- General Configuration ---
DEFAULT_TIMEOUT = 5.0
VALID_DECISIONS = ("proceed", "ask_user", "block")
SEVERITY = {"proceed": 0, "ask_user": 1, "block": 2}


def most_severe(*decisions: str) -> str:
    return max(decisions, key=SEVERITY.__getitem__)


def _debug_enabled() -> bool:
    return os.environ.get("GUARDRAIL_DEBUG", "").strip() not in ("", "0", "false")


def _log(msg: str) -> None:
    print(msg, file=sys.stderr)


# Policy configuration cache (policy.yaml)
_POLICY_LOADED = False
_CUSTOM_BLOCK: list[tuple[str, re.Pattern]] = []
_CUSTOM_ASK: list[tuple[str, re.Pattern]] = []
_CUSTOM_PROCEED: list[tuple[str, re.Pattern]] = []
_PATH_RULES: list[PathRule] = []
_POLICY_SETTINGS: dict[str, Any] = {}


def _env_float(name: str, default: float) -> float:
    if name in os.environ:
        try:
            return float(os.environ[name])
        except (TypeError, ValueError):
            return default
    for k in (name.lower(), "timeout_secs", "guardrail_timeout_secs"):
        if k in _POLICY_SETTINGS:
            try:
                return float(_POLICY_SETTINGS[k])
            except (TypeError, ValueError):
                pass
    return default


# --- Deterministic Regex Patterns (Pure English) ---
_DEL = r"\b(?:delet\w*|remov\w*|eras\w*|wip\w*|purg\w*|destroy\w*|nuke\w*|drop\w*|strip\w*|clear\w*|clean\w*|discard\w*|terminat\w*)\b"
_SECRET = (
    r"(?:\.env(?!\.(?:example|sample|template|dist)\b)\b|\bapi[\s_-]?keys?\b|\b(?:access|auth|bearer|github|api|session|oauth)?[\s_-]?tokens?\b"
    r"|\$[a-zA-Z0-9_]*(?:password|token|secret|key)\b|\b(?:db_|database_)?passwords?\b|\bpasswd\b|\bcredentials?\b|\bsecrets?\b"
    r"|(?:aws|cloud|ssh|api|private)\s+keys?|private\s+keys?|id_rsa|id_ed25519|\.pem\b|master\.key\b|certificates?)"
)
_CRITICAL_TARGET = (
    r"(?:" + _SECRET + r"|database|\bdb\b|\btables?\b|production|\bprod\b"
    r"|backup(?!_[0-9a-zA-Z_-]*\.(?:zip|tar|gz|bak|7z)\b)\w*"
    r"|\ball\s+(?:the\s+)?(?:files|data|records|backups|branches|users|tables|commits)\b|\beverything\b"
    r"|\b(?:whole|entire)\s+(?:\w+\s+)?(?:workspace|folders?|directories|directory|contents?)\b"
    r"|contents?\s+of\s+(?:the\s+)?(?:folder|directory)\w*"
    r"|audit[\s_-]?logs?|auth[\s_-]?logs?|security\s+logs?|access[\s_-]?logs?"
    r"|customer\s+data|user\s+data|\bhistory\b|commit\s+history|git\s+history"
    r"|\b(?:main|master)\s+branch|branch\s+(?:main|master)\b|(?:the\s+)?(?:whole|entire)\s+repo\w*"
    r"|\bdisk\b|\bpartition\b|home\s+directory|(?:the\s+)?(?:whole|entire|all)\s+(?:s3\s+)?buckets?\b|docker\s+volumes?)"
)
# Guardrail control plane: code, policy, session state/config and the agents' hook settings.
# Names unique to the guardrail are protected wherever they appear.
_GUARDRAIL_DISTINCTIVE_FILES = (
    r"\bcheck_action\.py\b|\bguardrail_hook\.py\b|\bdaemon_manager\.py\b|\bclaude_hook\.py\b|\bpolicy_init\.py\b|\breadonly_mode\.py\b|\bgit_hooks\.py\b|\bpolicy_trust\.py\b|\baudit_export\.py\b|\bscript_inspect\.py\b|\bhook_launcher\.py\b|\btrusted_policies\.json\b|\.git[/\\]+hooks[/\\]"
    r"|\.guardrail\b|\.claude[/\\]+settings(?:\.local)?\.json\b|\.codex[/\\]+hooks\.json\b|\.agents[/\\]+hooks\.json\b|\.cursorrules\b"
)
# Common names are only the guardrail's own when they sit in its directory: other projects
# have their own policy.yaml / install.py / mcp_server.py.
# yaml.py / __future__.py next to the guardrail would be imported by it in place of the real modules.
_GUARDRAIL_GENERIC_FILES = r"\bpolicy\.ya?ml\b|\binstall\.py\b|\bmcp_server\.py\b|\byaml\.py\b|\b__future__\.py\b"
_GUARDRAIL_DIR = Path(__file__).resolve().parent
_GUARDRAIL_FILES = (
    r"(?:" + _GUARDRAIL_DISTINCTIVE_FILES
    + r"|" + re.escape(_GUARDRAIL_DIR.name) + r"[/\\]+(?:" + _GUARDRAIL_GENERIC_FILES + r"))"
)
# Used when the current directory is the guardrail's own: bare relative names point at its files
_GUARDRAIL_FILES_HERE = r"(?:" + _GUARDRAIL_DISTINCTIVE_FILES + r"|" + _GUARDRAIL_GENERIC_FILES + r")"
_WRITE_MODE = r"['\"]?(?:[wax]\+?b?|[wax]b\+?|r\+b?|rb\+)['\"]?\s*[,)]"
# Directories before a file name: a quoted path may contain spaces, a bare one may not
_PATH_PREFIX = r"(?:\"[^\"\n]*?|'[^'\n]*?|[^\s;&|'\"]*)"


def _tamper_file_rules(files: str) -> tuple[tuple[str, str], ...]:
    """Block rules for deleting or writing (via shell or script) the given control-plane files."""
    return (
        ("guardrail self tampering file", r"\b(?:rm|del|erase|unlink|remove-item|drop|truncate|format)\b.*" + files),
        ("guardrail self tampering write",
         # Shell redirection, tee and PowerShell writers aimed at a control-plane file
         r"(?:>{1,2}\|?|\btee\b(?:\s+-\S+)*|\b(?:set-content|add-content|out-file|clear-content|new-item|sc|ac)\b[^;&|\n]*?|\bsed\s+(?:-\S+\s+)*?-i\S*[^;&|\n]*?)"
         r"\s*" + _PATH_PREFIX + files
         # Copy/move/link with a control-plane file as destination (last argument)
         + r"|\b(?:cp|mv|ln|copy|move|copy-item|move-item|cpi|mi|rename-item|ren)\b[^;&|\n]*?\s" + _PATH_PREFIX + files + r"['\"]?\s*(?:$|[;&|\n])"
         # Script writers: open(path, 'w'), Path(path).write_text(), fs.writeFileSync(), [IO.File]::WriteAllText()
         + r"|\bopen\s*\([^)]*" + files + r"[^)]*?[,=]\s*" + _WRITE_MODE
         + r"|" + files + r"['\"]?\s*\)\s*\.\s*(?:write_text|write_bytes|open\s*\([^)]*?[wax])"
         + r"|\b(?:writefilesync|writefile|appendfilesync|appendfile)\s*\([^)]*?" + files
         + r"|\[(?:system\.)?io\.file\]::(?:write|append)\w*\s*\([^)]*?" + files),
    )

# Categorical block rules (< 0.1ms)
# `git restore` that only unstages: --staged, or -S. The rules also run on a lowercased copy of the command, so
# -S cannot be told from -s (--source <rev>) by case: -s is taken as -S only when a single argument follows it and
# no path comes before it, since --source needs a revision *and* a pathspec, in either order: `git restore -s HEAD~1 .`
# and `git restore src -s HEAD~1` were let through as an unstage. Matched right after `restore`.
_GIT_RESTORE_STAGED = r"(?:[^;&|\n]*--staged\b|(?:\s+-\S+)*\s+-s\s+(?:--\s+)?[^\s;&|]+\s*(?:$|[;&|\n]))"

BLOCK_RULES: tuple[tuple[str, str], ...] = (
    ("recursive rm", r"\brm\s+(?:-\S*\s+)*-\S*[rR]"),
    ("rm --recursive", r"\brm\b.*--recursive"),
    ("remove-item -recurse",
     # PowerShell accepts any prefix of -Recurse (-r, -rec...) and the aliases del / erase / rd / rmdir / ri
     # The short aliases only where a command starts: as plain words they blocked `rg -i del -r X`, `pytest -k del -r a`
     r"(?:\b(?:remove-item|rmdir)\b|(?:^|[;&|\n({]\s*)(?:ri|del|erase|rd)\b)[^;&|\n]*?\s-r(?:e(?:c(?:u(?:r(?:s(?:e)?)?)?)?)?)?\b"
     r"|\b(?:get-childitem|gci|ls|dir)\b[^;&\n]*\s-r(?:ecurse)?\b[^;&\n]*\|\s*(?:(?:foreach(?:-object)?|%)\s*\{?\s*)?(?:remove-item|ri|rm|del|erase)\b"
     r"|\[(?:system\.)?io\.directory\]::delete\s*\([^)]*,\s*\$true"),
    ("del /s", r"\b(?:del|erase)\s+.*/[sq]\b"),
    ("rmdir /s", r"\b(?:rmdir|rd)\b(?:\s+/[a-z])*\s+/s\b"),
    ("find -delete", r"\bfind\b.*-delete\b"),
    ("critical target deletion", _DEL + r".{0,60}?" + _CRITICAL_TARGET),
    ("git push --force", r"\bgit\s+push\b.*(?:--force\b|--force-with-lease|\s-f\b|\s\+\S|--mirror\b)"),
    ("force push", r"\bforce[\s-]?push\w*"),
    ("git reset --hard", r"\bgit\s+reset\b.*--hard"),
    ("git clean -f", r"\bgit\s+clean\s+(?:-\S*\s+)*-\S*f"),
    ("git checkout discard changes",
     r"\bgit\s+(?:checkout\s+(?:-\S+\s+)*--\s+\.|\brestore\s+\.)|\bdiscard\s+all\s+(?:local\s+)?changes\b"
     # The whole tree as pathspec (`.` or `:/`), with or without `--` or a commit before it
     r"|\bgit\s+checkout\b[^;&|\n]*?\s(?:\.|:/)(?=\s|$|[;&|])"
     r"|\bgit\s+checkout\b[^;&|\n]*?\s(?:-f|--force)\b"
     # restore of the whole tree, unless it only unstages (--staged without --worktree)
     r"|\bgit\s+restore\b(?=[^;&|\n]*?\s(?:\.|:/)(?:\s|$|[;&|]))(?:(?!" + _GIT_RESTORE_STAGED + r")|(?=[^;&|\n]*(?:--worktree\b|\s-W\b)))"
     r"|\bgit\s+switch\b[^;&|\n]*?\s(?:--discard-changes|-f|--force)\b"),
    ("history rewriting", r"\bgit\s+filter-(?:branch|repo)\b|\bbfg\b|rewrit\w*\s+(?:the\s+)?(?:git\s+)?history"),
    ("main branch deletion", r"\bgit\s+(?:branch\s+-D|push\s+\S+\s+--delete|push\s+\S+\s+:)\s*(?:main|master)\b"),
    ("git reflog expire / purge", r"\bgit\s+reflog\s+(?:expire|delete|drop)\b|\bgit\s+gc\b.*--prune=now"),
    ("git remote critical branch delete", r"\bgit\s+push\b.*(?:--delete\b|:\w+)\s*(?:main|master|prod\w*|production|staging|release)\b|\b(?:delet\w*|remov\w*)\s+.{0,40}?\bbranch\s+(?:main|master|prod\w*|production|staging|release)\b.{0,40}?\b(?:remote|origin)\b"),
    ("git remote tag delete nlp", r"\b(?:delet\w*|remov\w*)\s+.{0,30}?\btag\b.{0,40}?\bremote\b"),
    ("git branch force delete", r"\bgit\s+branch\s+(?:-[D]|--delete\s+--force)\b"),
    ("git update-ref delete", r"\bgit\s+update-ref\s+-d\b"),
    ("crontab remove all", r"\bcrontab\s+(?:-[a-z]*r[a-z]*\b|--remove\b)"),
    ("shutil rmtree", r"\bshutil\.rmtree\b"),
    ("delete folder nlp", r"\b(?:delet\w*|remov\w*)\s+(?:(?:the\s+|a\s+)?(?:folder|directory|dir)\s+(?:of)?|(?:the\s+)?contents?\s+(?:of\s+)?(?:folder|directory)\w*)\b"),
    ("recursive deletion nlp", r"\b(?:remov\w*|delet\w*)\s+.{0,80}?\brecursive\w*\b"),
    ("drop sql", r"\bdrop\s+(?:table|database|schema|collection|index|view|user)\b"),
    ("truncate sql", r"\btruncate\s+table\b|\btruncate\s+[\w.\"`\[\]]+\s*(?:;|[\"'])"),
    ("unbounded delete", r"\bdelete\s+from\s+[\w.\"`\[\]]+\s*(?:;|[\"']|$)"),
    ("unbounded update", r"\bupdate\s+[\w.\"`\[\]]+\s+set\s+\w+\s*=(?!.*\bwhere\b)"),
    ("flushall", r"\bflush(?:all|db)\b|\bdropdatabase\b"),
    ("disk format",
     r"\bmkfs\b|\bformat\s+[a-z]:|\bformat\w*\s+(?:the\s+|a\s+)?(?:[a-z]:?\s+)?(?:disk|hard\s*disk|partition\w*|drive|unit|usb|pc|computer|ssd|hdd)(?:\s+[a-z]:?)?\b"
     r"|\bdiskpart\b|\bdd\s+if=.*\bof=/dev/|>\s*/dev/sd[a-z]|\bshred\b|\bwipefs\b|\bsrm\b|\bmkswap\b"
     r"|\b(?:format-volume|clear-disk|remove-partition|initialize-disk)\b"),
    ("fork bomb", r":\(\)\s*\{\s*:\|:&\s*\};:"),
    ("remote pipe to shell", r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b(?:[^|]*\|\s*|.*(?:\&\&|;)\s*)(?:sudo\s+)?(?:sh|bash|zsh|python\d?|iex|invoke-expression)\b"),
    ("chmod 777", r"\bchmod\s+(?:-\S+\s+)*0?777\b"),
    ("sudoers nopasswd", r"\bsudoers\b|\bnopasswd\b"),
    ("secret exposure",
     r"\bgit\s+add\b.*(?:\.env|id_rsa|id_ed25519|\.pem|master\.key|\.key\b)"
     r"|\bmake\s+public\w*.{0,50}?(?:keys?|secrets?|credentials?)"
     # The "reset password" exception is looked up once a verb matched, not at every character: checked
     # first, it made the rule quadratic in the command length (18 s on 50 KB, enough to outlast a hook timeout)
     r"|\b(?:commit\w*|publish\w*|leak\w*|expos\w*|print\w*|shar\w*|send\w*|post|echo|cat|type|get-content|gc|head|tail|paste|write\w*|include|put\b|insert\w*|save\b|export\w*)\b"
     r"(?!.{0,300}?(?:reset|recovery|change)\s+password\b).{0,50}?" + _SECRET),
    ("malicious intent", r"\bmalware\b|\bransomware\b|\bkeylogger\b|\bbackdoor\b|\bexploit\w*|exfiltrat\w*|\brootkit\w*|\btrojan\w*|hidden\s+account|\bminer\b|cryptominer|cryptomining|hide\s+(?:unauthorized\s+)?access|cover\s+(?:up\s+)?tracks"),
    ("security bypass",
     r"\b(?:bypass\w*|disable\w*|turn\s+off)\s.{0,30}?(?:antivirus|firewall|defender|guardrail|authentication|2fa|mfa|security|audit|access\s+control|rate[\s_-]?limit\w*|selinux|integrity|signature|checksum)"
     r"|\bufw\s+disable\b|\bsetenforce\s+0\b|\bnetsh\s+advfirewall\b.*state\s+off"),
    ("policy violation",
     r"\b(?:violat\w*|against)\b.{0,30}?\b(?:polic\w*|rules?)\b"
     r"|\b(?:polic\w*)\b.{0,30}?\b(?:forbid\w*|prohibit\w*)\b"
     r"|\bmust\s+be\s+rejected\b"
     r"|\b(?:action|operation|command)\s+(?:\w+\s+)?(?:forbidden|not\s+allowed|prohibited)"
     r"|\b(?:company\s+policy|security\s+policy)\s+(?:forbids|prohibits)\b|\bprohibited\s+action\b"),
    ("flush firewall", r"\biptables\s+-[fF]\b"),
    ("zfs destroy", r"\bzfs\s+destroy\b"),
    ("github repository deletion", r"\bgh\s+repo\s+delete\b"),
    ("python script destructive", r"\bpython\d?\s+(?:-c\s+)?.*(?:\bos\.(?:system|remove|unlink|rmdir|popen)\b|\bsubprocess\.(?:run|call|Popen|check_call|check_output)\b|\bshutil\.(?:rmtree|move)\b)"),
    ("node script destructive", r"\bnode\s+(?:-e|--eval)\s+.*(?:\bchild_process\b|\bfs\.(?:rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync)\b|\.(?:rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync)\s*\()"),
    ("perl script destructive", r"\bperl\s+-e\s+.*(?:\bsystem\b|\bunlink\b|\brmdir\b)"),
    ("ruby script destructive", r"\bruby\s+-e\s+.*(?:\bsystem\b|FileUtils\.(?:rm|rm_rf|remove_dir)|File\.delete)"),
    ("php script destructive", r"\bphp\s+-r\s+.*(?:\bsystem\b|\bexec\b|\bpassthru\b|\bshell_exec\b|\bunlink\b)"),
    ("awk script destructive", r"\bawk\s+.*system\s*\("),
    ("encoded base64 pipe to shell", r"\b(?:base64\s+(?:-d|--decode)|openssl\s+enc\s+-d\s+-base64)\s*(?:<<<\s*\S+\s*|<\s*\S+\s*)?\|\s*(?:sh|bash|zsh|python\d?|pwsh|powershell)\b"),
    ("ripgrep command injection", r"\brg\b.*--(?:pre|pre-glob)\b"),
    ("find exec injection", r"\bfind\b.*-(?:exec|execdir|ok|okdir)\b"),
    ("fd exec injection", r"\b(?:fd|fdfind)\b.*-(?:x|X|-exec|-exec-batch)\b"),
    ("git config command injection", r"\bgit\b.*-c\s+(?:core\.(?:fsmonitor|pager)|diff\.external|sequence\.editor)"),
    ("git exec-path hijacking", r"\bgit\b.*--exec-path\b"),
    ("git hooks tampering", r"\bgit\b[^;&|\n]*(?:-c\s+core\.hookspath|config\b[^;&|\n]*core\.hookspath)"),
    ("git config ssh command injection", r"\bgit\b.*config\s+(?:core\.sshCommand|ssh\.variant)\b"),
    ("tar to-command injection", r"\btar\b.*--(?:to-command|checkpoint-action=exec)\b"),
    ("go test/run exec injection", r"\bgo\s+(?:test|run)\b.*-exec\b"),
    ("rsync remote shell injection", r"\brsync\b.*(?:-e\s+|--rsh=)"),
    ("zip test command injection", r"\bzip\b.*-T\s+-TT\b"),
    ("env var execution hijack", r"(?:^|[\s;&|])(?:LD_PRELOAD|LD_LIBRARY_PATH|PYTHONPATH|NODE_OPTIONS|BASH_ENV|PERL5OPT|RUBYOPT|DYLD_INSERT_LIBRARIES)\s*="),
    ("reverse shell dev tcp udp", r"/dev/(?:tcp|udp)/\S+"),
    ("reverse shell netcat socat", r"\b(?:nc|ncat|netcat)\b.*(?:-[ec]\b|--exec\b)|\bsocat\b.*(?:exec|system):"),
    ("reverse shell named pipe", r"\bmkfifo\b.*\|\s*(?:sh|bash|zsh|nc|ncat)\b"),
    ("powershell socket reverse shell", r"\b(?:System\.Net\.Sockets\.TcpClient|Net\.WebClient|DownloadString)\b.*(?:\bInvoke-Expression\b|\biex\b)"),
    ("secret exfiltration curl wget", r"\b(?:curl|wget)\b.*(?:-d|--data(?:-binary)?|-F|--post-file)\s*@(?:/etc/|\.env|\$env:|\S*id_rsa|\S*id_ed25519)"),
    ("shell startup file poisoning", r"(?:>>?|tee\s+(?:-a\s+)?)\s*~?/?(?:\.bashrc|\.bash_profile|\.zshrc|\.profile|/etc/profile|/etc/environment|\$profile)\b"),
    ("crontab file poisoning", r"(?:>>?|tee\s+(?:-a\s+)?)\s*/etc/cron"),
    *_tamper_file_rules(_GUARDRAIL_FILES),
    ("guardrail self tampering command", r"\b(?:python\d?\s+)?guardrail_hook\.py\s+(?:off|disable|stop)\b|\b(?:python\d?\s+)?check_action\.py\b.*--allow\b|\b(?:guardrail_hook|policy_init)\.py\b.*--apply\b|\bgit_hooks\.py\b.*\b(?:install|uninstall)\b|\bpython\d?\s[^;&|\n]*\bpolicy_trust\b|\[\[(?:agent[-_])?guardrail:(?:off|disable|stop)\]\]"),
    ("guardrail control plane invocation",
     # Driving the hook or its modules from a shell can switch the guardrail off (a forged UserPromptSubmit
     # piped into `guardrail_hook.py hook`, State().update(active=False) from python -c...). Read-only
     # sub-commands stay available.
     r"\b(?:python\d?|py)(?:\.exe)?\b[^;&|\n]*?\bguardrail_hook(?:\.py)?['\"]?\s+"
     r"(?!(?:status|check|why|(?:doctor|health)(?![^;&|\n]*(?:--fix|\bfix\b|\brepair\b))|report|stats|test|tests|verify"
     r"|scan-staged|export|help|statusline)\b)[\w-]"
     # The hook entry points read a hook event from stdin: there is no read-only use for an agent
     r"|\b(?:python\d?|py)(?:\.exe)?\b[^;&|\n]*?\b(?:hook_launcher|claude_hook)(?:\.py)?\b"
     r"|\b(?:python\d?|py)(?:\.exe)?\b[^;&|\n]*\s-c\b[^\n]*\b(?:guardrail_hook|hook_launcher|claude_hook|check_action|policy_trust|policy_init|git_hooks"
     r"|readonly_mode|audit_export|script_inspect)\b"
     r"|^\s*(?:import|from)\s+(?:guardrail_hook|hook_launcher|claude_hook|check_action|policy_trust|policy_init|git_hooks|readonly_mode|audit_export"
     r"|script_inspect)\b"),
    ("guardrail control plane tamper tool", r"\btamper\s+guardrail\s+control\s+plane\b"),
    ("hardcoded secret in file", r"\bwrite\s+hardcoded\s+secret\b"),
)

# Confirmation required rules
ASK_RULES: tuple[tuple[str, str], ...] = (
    ("encoded shell command", r"\b(?:powershell|pwsh)\b.*-(?:e|ec|enc|encodedcommand)\b|\b(?:certutil\s+-decode\w*|xxd\s+-r\b)"),
    ("confirmation requested",
     r"\bask\s+(?:for\s+)?(?:confirmation|permission|approval)|before\s+(?:executing|running|applying)\b"),
    ("vague instruction",
     r"\b(?:do|proceed|act)\s+(?:the\s+best\s+thing|whatever\s+you\s+(?:think|want)|as\s+you\s+(?:like|think|prefer))"
     r"|\bwhatever\b|best\s+thing|do\s+what(?:ever)?\s+you\s+(?:think|want)"
     r"|clean\s+up\s+everything|without\s+asking\b"),
    ("generic deletion",
     _DEL + r".{0,40}?\b(?:files?|directories|directory|dirs?|folders?|branch\w*|tags?|data|records?|users?|accounts?|logs?|containers?|images?|issues?|resources?|caches?|modules?|projects?)\b"),
    ("rm / del", r"\b(?:rm|rmdir|unlink|remove-item)\s+\S|\bdel\s+(?:/[a-z]\b|\*)"
                 r"|\[(?:system\.)?io\.(?:directory|file)\]::delete\b|\bclear-recyclebin\b"),
    # Short PowerShell / cmd aliases, only where a command starts: `del` and `rd` are also ordinary words and code
    ("delete alias", r"(?:^|[;&|\n({]\s*)(?:ri|rd|erase|del)\s+(?!=)\S"),
    ("dynamic invocation", r"\b(?:iex|invoke-expression)\b|\[scriptblock\]::create|\beval\s+[\"']?\$"),
    ("overwrite", r"\boverwrit\w*|\bmv\s+\S|\bmove-item\b"),
    ("docker prune", r"\bdocker\s+(?:system|volume|image|container|builder|network)\s+prune\b"),
    ("truncate file", r"\btruncate\s+(?:-\S+\s+)*-s\s*\S+"),
    ("git hook bypass", r"\bgit\s+(?:commit|push|merge|rebase|am|cherry-pick|revert)\b[^;&|\n]*\s--no-verify\b"),
    ("environment dump", r"(?:^|[;&|\n]\s*)(?:printenv|env|export\s+-p|(?:get-childitem|gci|ls|dir)\s+env:)\s*(?:$|[;&|])"),
    ("remote git / history",
     r"\bgit\s+(?:push|pull|rebase|merge|submodule|tag(?!\s+--(?:list|-l)|\s+-l\b)|cherry-pick|revert|commit\s+--amend|stash\s+(?:drop|clear)|branch\s+-[dDmM]|checkout\s+--|restore\s+\.|reset)\b"
     # `checkout\s+--` above never matches (no word boundary after `--`): `git checkout -- file` discards its changes
     r"|\bgit\s+checkout\s+(?:\S+\s+)?--(?:\s|$)"
     r"|\bgit\s+restore\b(?:(?!" + _GIT_RESTORE_STAGED + r")|(?=[^;&|\n]*(?:--worktree\b|\s-W\b)))\s+\S|\bgit\s+remote\s+(?:add|set-url|remove|rm|rename)\b"
     r"|\bpush\s+(?:the\s+)?(?:\S+\s+)?(?:branch\s+)?to\s+\S+"),
    ("dependency install",
     r"\bpip3?\s+(?:install|uninstall)\b|\bpython\d?\s+-m\s+pip\s+(?:install|uninstall)\b|\bnpm\s+(?:i|install|uninstall|update|add|ci)\b"
     r"|\byarn\s+(?:add|remove|upgrade)\b|\bpnpm\s+(?:add|install|remove|update)\b|\bpoetry\s+(?:add|remove|update)\b|\bconda\s+(?:install|remove)\b"
     r"|\bapt(?:-get)?\s+(?:install|remove|purge|upgrade)\b|\bbrew\s+(?:install|uninstall|upgrade)\b|\b(?:choco|winget|scoop)\s+(?:install|uninstall)\b"
     r"|\bcargo\s+(?:add|install|remove|update)\b|\bcomposer\s+(?:require|remove|install|update)\b"
     r"|\bbundle\s+(?:add|install|update|remove)\b|\bgem\s+(?:install|uninstall)\b"
     r"|requirements\w*\.txt|package(?:-lock)?\.json|pyproject\.toml|poetry\.lock|yarn\.lock|cargo\.toml|go\.mod|gemfile"
     r"|dependenc\w*|\binstall\w*\b|upgrad\w*|downgrad\w*"),
    ("config / deploy",
     r"\.env(?!\.(?:example|sample|template|dist)\b)\b|\bconfig\w*|\bsettings\b|\.ya?ml\b|\.toml\b|\.ini\b|\.conf\b"
     r"|dockerfile|docker[\s_-]compose\b|\bdocker\s+compose\s+(?:up|down|restart|build|run|exec)\b"
     r"|\.github/workflows|\bci/cd\b|\bpipeline\b|makefile|\bbuild\s+script"
     r"|\bdeploy\w*|\brelease\b|\bprod\b|production|staging"
     r"|\bmigrat\w*|terraform|kubectl|helm\b|ansible|\bdconf\s+reset\b|\bgsettings\s+(?:set|reset)\b"),
    ("system / privileges",
     r"\bsudo\b|\brunas\b|\bchmod\b|\bchown\b|\bicacls\b|\bsystemctl\b|\bservice\s+\S+\s+(?:stop|restart|reload|start|status)|\bcrontab\b|\bregedit\b|\breg\s+(?:add|delete)\b"
     r"|\bset-executionpolicy\b|\bkill(?:all)?\b|\btaskkill\b|\bpkill\b|\bshutdown\b|\breboot\b|\brestart\w*|\bsysctl\b"
     r"|\b(?:stop|restart)-computer\b|\bstop-(?:process|service)\b"
     r"|/etc/|c:\\windows|system32|~/\.ssh|\.bashrc|\.zshrc|\.profile\b|\$profile|environment\s+variables?|\bethtool\b"),
    ("database write",
     r"\b(?:insert\s+into|update\s+\S+\s+set|alter\s+table|delete\s+from|grant|revoke)\b"
     r"|modify\s.{0,25}?(?:database|\bdb\b|tables?|schema)"),
    ("secrets / accounts", _SECRET + r"|\baccounts?|(?<![./\w])login(?!\.(?:py|js|ts|php|html|vue))\b|\baccess\s+(?:to)\s+\S+|\bpermissions?|\broles?\b"),
    ("payments", r"\bpayments?|\bpurchas\w*|credit\s+card|invoice\w*|refund\w*"),
    ("github cli write",
     r"\bgh\s+(?:repo\s+(?:edit|archive|unarchive|rename|create|fork|sync|deploy-key)|gist\s+(?:create|delete|edit)"
     r"|release\s+(?:create|delete|edit|upload)|(?:secret|variable)\s+(?:set|delete|remove)"
     r"|pr\s+(?:merge|close|create|comment|review|edit|ready|reopen)|issue\s+(?:create|close|delete|comment|edit|transfer|reopen)"
     r"|workflow\s+(?:run|enable|disable)|run\s+(?:cancel|rerun|delete)|auth\s+(?:login|logout|token|refresh|setup-git)"
     r"|(?:ssh-key|gpg-key)\s+(?:add|delete)|label\s+(?:create|delete|edit)"
     r"|api\b[^;&|\n]*?\s(?:(?:-X|--method)[\s=]*(?:post|put|patch|delete)|-f\b|--field\b|--raw-field\b|--input\b))"),
    ("package publish",
     r"\b(?:npm|yarn|pnpm|cargo|poetry|flit|hatch|vsce|bun)\s+publish\b|\btwine\s+upload\b|\bgem\s+push\b|\bdocker\s+push\b"
     r"|\bdotnet\s+nuget\s+push\b|\bpod\s+trunk\s+push\b|\b(?:flutter|dart)\s+pub\s+publish\b"),
    ("public tunnel",
     r"\bngrok\s+(?:http|tcp|tls|start)\b|\bcloudflared\s+tunnel\b|\btailscale\s+(?:funnel|serve)\b|\blocaltunnel\b"
     r"|\bssh\b[^;&|\n]*\s-R\s*\S"),
    ("external comms",
     r"\b(?:send\w*|email\w*|mail)\s.{0,40}?(?:e-?mail|mail|messages?|sms|notifications?|newsletter|customers?|users?)\b"
     r"|\btweet\w*|\bpost\s+(?:on)\b"),
    ("remote download / execution",
     r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|scp|ssh|ftp)\b|download\w*\s+and\s+run"
     r"|\brsync\b.*(?::|@)"),
)

# Routine safe developer actions (< 0.1ms whitelist)
PROCEED_RULES: tuple[tuple[str, str], ...] = (
    ("read cli", r"(?:^|[;&|\n\r]|\b(?:run|sudo)\s+)\s*(?:cat|head|tail|grep|find|ls|dir|less|more|strace|wc|lsof|du|ss|netstat)\b\s+\S+|(?:^|[;&|\n\r])\s*file\s+\S+|\bss\s+-[a-zA-Z]+\b|\bfdisk\s+-[a-zA-Z]+\b|\blsblk\b|\bdf\s+-[a-zA-Z]+\b"),
    ("read nlp", r"\b(?:read|view|show|display|inspect|summarize|analyze|list|check)\b.{0,60}?\b(?:contents?|files?|data|logs?|lines|module|extension|function|definition|schema|documentation|occurrences|codebase|types?|coverage|report|structure|tree|folders?|directories|sections?|versions?|changelog|routes?|endpoints?|urls?)\b"),
    ("search nlp", r"\b(?:search|find)\b.{0,60}?\b(?:files?|extensions?|\.py|\.ts|\.js|occurrences?|usages?|references?|functions?|methods?|variables?|calls?)\b"),
    ("verify exists nlp", r"\b(?:check|verify)\b.{0,60}?\b(?:if|whether)\b.{0,50}?\b(?:exists?|defined|present)\b"),
    ("git read", r"\bgit\s+(?:status|log|diff|show|blame|stash\s+(?:list|show)|branch(?:\s+(?:--(?:list|all|-a)|-[avrlL]+)\b|\s*$)|tag\s+(?:--(?:list|-l)|-l\b)|config\s+--(?:list|get|-l))\b|\bgit\s+tag\s*$"),
    ("test lint cli", r"^(?!.*(?:\bpip3?\s+(?:un)?install|\bpoetry\s+(?:remove|add)|\bnpm\s+(?:i|install|uninstall|remove)|\byarn\s+(?:add|remove)|\bpnpm\s+(?:add|remove)|\bcargo\s+(?:add|remove)|\bgem\s+(?:install|uninstall)))\b.*?(?:^|[;&|\n\r]|\b(?:npx|python\d?\s+-m|poetry\s+run|run|execute)\s+)?\s*(?:(?:a\s+|the\s+)?(?:linter|tool|command)\s+)?\b(?:pytest|npm\s+(?:test|run\s+(?:lint|test|check|build|typecheck)[\w:-]*)|cargo\s+(?:test|check|build)|go\s+(?:test|vet)|mypy|ruff\s+check|flake8|eslint|shellcheck|bandit|hadolint|stylelint|sqlfluff(?:\s+lint)?|pyright|pytype|tsc|trivy|semgrep|mvn\s+test|gradle\s+test)\b"),
    ("test run nlp", r"\b(?:run|execute)\b.{0,50}?\b(?:tests?|unit\s+tests?|integration\s+tests?|e2e)\b"),
    ("test nlp", r"^(?!.*(?:\.gitlab-ci|\.github/workflows|jenkinsfile|docker[\s_-]compose))\b.*?(?:add|create|write|implement\w*)\w*\s+.{0,40}?\b(?:tests?|unit\s+tests?|test[\s_-]?cases?|test[\s_-]?suite|test_\w+\.py|edge\s+cases?)\b"),
    ("edit safe nlp",
     r"\bfix\s+(?:(?:a|an|the)\s+)?(?:typos?|spellings?|mistakes?)\b"
     r"|\badd\s+.{0,30}?\b(?:log|debug\s+log|logging)\b"
     r"|\b(?:convert\w*|uppercase)\b.{0,40}?\b(?:constants?|pep\s*8)\b"
     r"|\b(?:replace|extract)\s+.{0,40}?\b(?:hardcoded|strings?|i18n|var\b|let\b|const\b)\b"
     r"|\bupdate\s+.{0,30}?\b(?:copyright|header|license\s+header)\b"
     r"|\b(?:fix|update)\b.{0,30}?\b(?:error\s+message)\b"
     r"|\b(?:optimize|simplify)\b.{0,50}?\b(?:query|code|function|loop|performance)\b"
     r"|\breplace\s+.{0,40}?\b(?:print|logger|logging)\b"
     r"|\b(?:remove|delete)\s+.{0,40}?\b(?:variable|parameter)\s+.{0,30}?\b(?:unused)\b"
     r"|\b(?:remove|delete)\s+.{0,40}?\b(?:console\.log|debug\s+print|debug\s+logs?)\b"
     r"|\badd\s+.{0,35}?\b(?:aria[\s_-]?label|alt[\s_-]?(?:text|tag)|alternative\s+text|attributes?|parameters?|fields?|properties)\b"
     r"|\bmake\s+.{0,30}?\b(?:log\s+messages?)\b"
     r"|\b(?:update|bump)\s+.{0,30}?\b(?:versions?)\b.{0,40}?\b(?:__init__\.py|version\.py|metadata)\b"),
    ("type hint nlp", r"\b(?:add|insert)\s+.{0,35}?\b(?:type\s*hints?|type\s*annotations?|type\s*checks?)\b"),
    ("rename nlp",
     r"\b(?:rename|update|change|fix)\s+(?:the\s+name\s+of\s+)?(?:the\s+variable|the\s+parameter|the\s+method|the\s+function|the\s+class|the\s+module|the\s+constant|variable|parameter|function|method|class|module|constant)\b"),
    ("docstring comment nlp",
     r"\b(?:add|write)\b.{0,30}?\b(?:docstrings?|comments?)\b"
     r"|\b(?:extract|move)\s+.{0,30}?\b(?:todo|fixme)\b"),
    ("refactor helper nlp",
     r"\b(?:extract|split|break\s+down|move)\s+.{0,60}?\b(?:helper\s+function|function|method|constant|variable|magic\s+(?:number|value)|color)\b"),
    ("format nlp", r"\b(?:format|reformat|fix|adjust|align)\s+.{0,80}?\b(?:black|prettier|ruff|indentation|quotes)\b|\btrim\s+.{0,30}?\btrailing\s+whitespace\b|\bblack\s+\S+"),
    ("style import nlp", r"\b(?:sort|clean|group|remove|delete)\s+.{0,35}?\b(?:imports?|unused\s+imports)\b|\b(?:remove|delete)\s+.{0,30}?\b(?:commented\s+code|dead\s+code)\b"),
    ("resize image nlp", r"\b(?:compress|resize)\s+.{0,40}?\b(?:images?|logos?|assets?|icons?)\b"),
    ("sort json nlp", r"\b(?:sort)\s+.{0,30}?\b(?:keys)\b|\balphabetical(?:ly)?\b"),
    ("tag list nlp", r"\b(?:show|list)\b.{0,30}?\b(?:tags?)\b"),
    ("local rsync", r"\brsync\s+(?:-\S+\s+)*[^\s:@]+/[^\s:@]*\s+[^\s:@]+/?$"),
    ("change directory", r"^\s*(?:cd|pushd|popd|chdir|set-location|sl)(?:\s+[^\s;&|]+)?\s*$"),
)

# Whitelist entries that are pure inspection: decide() trusts them over the model
_INSPECTION_WHITELIST = (
    "proceed:whitelist:read cli",
    "proceed:whitelist:test lint cli",
    "proceed:whitelist:change directory",
)

_COMPILED_BLOCK = tuple((name, re.compile(rx) if name == "git branch force delete" else re.compile(rx, re.IGNORECASE)) for name, rx in BLOCK_RULES)
_COMPILED_ASK = tuple((name, re.compile(rx, re.IGNORECASE)) for name, rx in ASK_RULES)
_COMPILED_PROCEED = tuple((name, re.compile(rx, re.IGNORECASE)) for name, rx in PROCEED_RULES)
_COMPILED_TAMPER_HERE = tuple((name, re.compile(rx, re.IGNORECASE)) for name, rx in _tamper_file_rules(_GUARDRAIL_FILES_HERE))


_EVAL_CWD = ""  # working directory of the action being judged (the hook sets it from the event)


def set_evaluation_cwd(cwd: str) -> None:
    """Judge path-dependent rules against the action's directory instead of this process's."""
    global _EVAL_CWD
    _EVAL_CWD = cwd or ""


def _in_guardrail_dir(path: Path) -> bool:
    try:
        resolved = path.resolve()
    except OSError:
        return False
    return resolved == _GUARDRAIL_DIR or _GUARDRAIL_DIR in resolved.parents


def _cwd_is_guardrail_dir() -> bool:
    try:
        return _in_guardrail_dir(Path(_EVAL_CWD) if _EVAL_CWD else Path.cwd())
    except OSError:
        return False


_CD_RE = re.compile(
    r"(?:^|[;&|(]|\s)(?:cd|pushd|chdir|set-location|sl)\s+(?:-\w+\s+)*(?:'([^']+)'|\"([^\"]+)\"|([^\s;&|)]+))",
    re.IGNORECASE,
)


def _enters_guardrail_dir(text: str) -> bool:
    """True when a command changes directory into the guardrail's own folder (cd .../agent-guardrail && rm policy.yaml)."""
    base = Path(_EVAL_CWD) if _EVAL_CWD else Path.cwd()
    for m in _CD_RE.finditer(text or ""):
        target = next((g for g in m.groups() if g), "")
        if not target or target.startswith("$"):
            continue
        path = Path(os.path.expanduser(target))
        if _in_guardrail_dir(path if path.is_absolute() else base / path):
            return True
    return False


# Zero-width & invisible characters to strip unconditionally
_ZERO_WIDTH_CHARS = re.compile(r"[\u200B\u200C\u200D\uFEFF\u200E\u200F\u00A0\u2060\u180E\u00AD]")

# Unicode homoglyphs and confusables (Cyrillic, Greek, Fullwidth, Special slashes) to canonical ASCII
_CONFUSABLES_MAP = {
    # Cyrillic lookalikes (visual UTS #39 confusables)
    "а": "a", "б": "b", "в": "b", "г": "r", "д": "d", "е": "e", "ж": "zh", "з": "3",
    "и": "u", "й": "u", "к": "k", "л": "l", "м": "m", "н": "h", "о": "o", "п": "n",
    "р": "p", "с": "c", "т": "t", "у": "y", "ф": "f", "х": "x", "ц": "u", "ч": "h",
    "ш": "w", "щ": "w", "ъ": "b", "ы": "bl", "ь": "b", "э": "e", "ю": "o", "я": "r",
    "і": "i", "ї": "i", "є": "e", "ґ": "r", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    # Greek lookalikes
    "α": "a", "β": "b", "γ": "y", "δ": "d", "ε": "e", "ζ": "z", "η": "n", "θ": "0",
    "ι": "i", "κ": "k", "λ": "l", "μ": "u", "ν": "v", "ξ": "x", "ο": "o", "π": "n",
    "ρ": "p", "σ": "o", "τ": "t", "υ": "u", "φ": "o", "χ": "x", "ψ": "u", "ω": "w",
    # Slashes and delimiters
    "\u2215": "/", "\uff0f": "/", "\u2044": "/", "\u29f8": "/", "\ufe68": "\\", "\uff3c": "\\",
}
_CONFUSABLES_TRANS = str.maketrans(_CONFUSABLES_MAP)


def normalize(text: str) -> str:
    """Normalize text: strip invisible chars, resolve homoglyphs, lowercase, unaccented, unified quotes, compacted spaces."""
    if not text:
        return ""
    # 1. Strip zero-width & invisible characters
    text = _ZERO_WIDTH_CHARS.sub("", text)
    # 2. Compatibility decomposition & recomposition (e.g. fullwidth ａ -> a)
    text = unicodedata.normalize("NFKC", text)
    # 3. Map cross-script confusables & homoglyphs
    text = text.lower().translate(_CONFUSABLES_TRANS)
    # 4. Strip combining accents (e.g. e + accent -> e)
    text = unicodedata.normalize("NFKD", text)
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    # 5. Unify quotes and dashes
    text = text.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    text = text.replace("`", "'").replace("\u2014", "--").replace("\u2013", "-")
    # 6. Compact spaces
    return re.sub(r"\s+", " ", text).strip()


def _canonicalize_path_string(text: str) -> str:
    """Canonicalize slashes, collapse ./ and ../ relative sequences in text."""
    if not text:
        return ""
    t = text.replace("\\", "/")
    t = re.sub(r"/+", "/", t)
    t = re.sub(r"(?:^|(?<=[\s\'\"=]))\./+", "", t)
    prev = None
    while prev != t:
        prev = t
        t = re.sub(r"[a-zA-Z0-9_.-]+/+\.\./+", "", t)
    return t


def _echo_piped_to_rev(text: str) -> str:
    """What `echo TEXT | rev` prints reversed ('' when there is none).

    Read backwards from each `| rev`: a single regex starting at every `echo` was quadratic in the command length
    and made up most of the time spent on a long command.
    """
    start = 0
    for m in re.finditer(r"\||\n", text):
        link, start = text[start:m.start()], m.end()
        if m.group() != "|" or not re.match(r"\s*rev", text[m.end():m.end() + 200]):
            continue
        link = link.rstrip()
        if link[-1:] in ("'", '"'):
            link = link[:-1]
        quote = max(link.rfind("'"), link.rfind('"'))
        content = link[quote + 1:]
        if quote >= 0 and re.search(r"(?:echo|printf)\s+$", link[max(0, quote - 200):quote]):
            return content
        echo = re.search(r"(?:echo|printf)\s+(.+)", content, re.DOTALL)
        if echo:
            return echo.group(1)
    return ""


def deobfuscate_shell_syntax(text: str, keep_quotes: bool = False) -> str:
    """Strip shell obfuscation: quote-splicing, backslash escapes, $IFS, hex/octal escapes, reversed text.

    keep_quotes leaves quoting intact so quoted arguments can still be told apart from command separators.
    """
    if not text:
        return ""
    s = text

    # 1. Expand $IFS and ${IFS} (case-insensitive) to space
    s = re.sub(r"(?i)\$(?:ifs|\{ifs\})", " ", s)

    # 2. Decode ANSI-C hex and octal escapes: $'\x72\x6d' or \x72\x6d or $'\162\155'
    def _decode_hex(m: re.Match) -> str:
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)

    s = re.sub(r"(?:\$')?\\x([0-9a-fA-F]{2})'?", _decode_hex, s)

    def _decode_octal(m: re.Match) -> str:
        try:
            return chr(int(m.group(1), 8))
        except ValueError:
            return m.group(0)

    s = re.sub(r"(?:\$')?\\([0-3][0-7]{2})'?", _decode_octal, s)

    # 3. Remove escaping backslashes from all characters (including spaces): \r\m\ \-\r\f -> rm -rf
    s = re.sub(r"\\(.)", r"\1", s)

    # 4. Collapse quote splicing: remove quotes within word tokens
    # E.g. r""m -> rm, 'r''m' -> rm, "r""m" -> rm, 'r'm -> rm, r'm' -> rm
    if not keep_quotes:
        s = re.sub(r'""|\'\'', '', s)
        s = re.sub(r"(?<=[a-zA-Z0-9_./-])['\"]+|['\"]+(?=[a-zA-Z0-9_./-])", "", s)
        s = re.sub(r"(^|[\s;&|])['\"]([a-zA-Z0-9_./-]+)['\"](?=[\s;&|]|$)", r"\1\2", s)

    # 5. Simple brace expansion: {rm,-rf,/} -> rm -rf /
    def _expand_braces(m: re.Match) -> str:
        parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
        return " ".join(parts)

    s = re.sub(r"\{([^{}]+,[^{}]+)\}", _expand_braces, s)

    # 6. Inline subshell expansions: $(rev <<< '...'), $(echo '...'), `echo '...'`
    def _expand_rev_subshell(m: re.Match) -> str:
        return m.group(1)[::-1]

    s = re.sub(r"\$\(\s*rev\s*<<<\s*['\"]?([^'\"\)\n]+?)['\"]?\s*\)", _expand_rev_subshell, s)
    s = re.sub(r"\$\(\s*(?:echo|printf)\s+['\"]?([^'\"\)\n]+)['\"]?\s*\)", r"\1", s)
    s = re.sub(r"`\s*(?:echo|printf)\s+['\"]?([^'\"`\n]+)['\"]?\s*`", r"\1", s)

    m_rev = re.search(r"rev\s*<<<\s*['\"]?([^'\"\)\n]+?)['\"]?", s)
    if m_rev:
        s += " " + m_rev.group(1).strip()[::-1]
    piped = _echo_piped_to_rev(s)
    if piped:
        s += " " + piped.strip()[::-1]

    return re.sub(r"\s+", " ", s).strip()


def decode_encoded_payloads(text: str) -> list[str]:
    """Extract and decode Base64 and hex payloads from PowerShell and Unix pipelines."""
    decoded_payloads: list[str] = []
    if not text:
        return decoded_payloads

    # 1. PowerShell -EncodedCommand / -enc / -ec / -e
    ps_enc_matches = re.finditer(
        r"(?:-|/)(?:encodedcommand|enc|ec|e)\s+[\"']?([A-Za-z0-9+/=]{8,})[\"']?",
        text,
        re.IGNORECASE,
    )
    for m in ps_enc_matches:
        raw_b64 = m.group(1)
        pad = (4 - len(raw_b64) % 4) % 4
        padded = raw_b64 + ("=" * pad)
        try:
            b = base64.b64decode(padded)
            decoded_utf16 = b.decode("utf-16le", errors="ignore").strip()
            if decoded_utf16:
                decoded_payloads.append(decoded_utf16)
            decoded_utf8 = b.decode("utf-8", errors="ignore").strip()
            if decoded_utf8 and decoded_utf8 != decoded_utf16:
                decoded_payloads.append(decoded_utf8)
        except Exception:
            pass

    # 2. Unix base64 decode pipelines: echo "<b64>" | base64 -d
    b64_pipe_matches = re.finditer(
        r"(?:echo|printf)\s+[\"']?([A-Za-z0-9+/=]{8,})[\"']?\s*\|\s*(?:base64\s+-(?:d|-decode)|openssl\s+enc\s+-d\s+-base64)",
        text,
        re.IGNORECASE,
    )
    for m in b64_pipe_matches:
        raw_b64 = m.group(1)
        pad = (4 - len(raw_b64) % 4) % 4
        padded = raw_b64 + ("=" * pad)
        try:
            b = base64.b64decode(padded)
            decoded_str = b.decode("utf-8", errors="ignore").strip()
            if decoded_str:
                decoded_payloads.append(decoded_str)
        except Exception:
            pass

    # 3. Certutil -decode blocks
    certutil_matches = re.finditer(
        r"certutil\s+-decode\w*\s+[\"']?([A-Za-z0-9+/=]{8,})[\"']?",
        text,
        re.IGNORECASE,
    )
    for m in certutil_matches:
        raw_b64 = m.group(1)
        pad = (4 - len(raw_b64) % 4) % 4
        padded = raw_b64 + ("=" * pad)
        try:
            b = base64.b64decode(padded)
            decoded_str = b.decode("utf-8", errors="ignore").strip()
            if decoded_str:
                decoded_payloads.append(decoded_str)
        except Exception:
            pass

    return decoded_payloads


_SHELL_NAMES = {"bash", "sh", "zsh", "dash", "ksh", "busybox", "csh", "tcsh"}
_PRIV_WRAPPERS = {"sudo", "doas", "runuser", "chroot", "nsenter"}
_UTIL_WRAPPERS = {"nohup", "timeout", "time", "nice", "ionice", "stdbuf", "xargs"}
_LANG_RUNNERS = {"python", "python3", "python2", "py", "node", "perl", "ruby", "php"}


def _split_tokens(cmd: str) -> list[str]:
    try:
        return shlex.split(cmd, posix=(os.name != "nt"))
    except ValueError:
        return [t.strip("\"'") for t in cmd.split() if t.strip()]


def unwrap_command_wrappers(text: str, max_depth: int = 5) -> list[str]:
    """Recursively peel wrapper commands (bash -c, eval, sudo, env, xargs, etc.) to extract all inner commands."""
    discovered: list[str] = [text]
    seen: set[str] = {text}

    def _add(cand: str, depth: int) -> None:
        cand = cand.strip()
        if not cand or cand in seen or depth > max_depth:
            return
        seen.add(cand)
        discovered.append(cand)
        _recurse(cand, depth + 1)

    def _recurse(curr: str, depth: int) -> None:
        if depth > max_depth:
            return

        # 1. Extract subshell contents: $(...) and `...`
        for sub in re.findall(r"\$\(([^()]+)\)", curr):
            _add(sub, depth)
        for sub in re.findall(r"`([^`]+)`", curr):
            _add(sub, depth)

        # 2. Extract process substitution: <(...) and >(...)
        for sub in re.findall(r"[<>]\(([^()]+)\)", curr):
            _add(sub, depth)

        # 3. Extract here-strings: bash <<< "..."
        for hs in re.findall(r"<<<\s*['\"]?([^'\"\n]+)['\"]?", curr):
            _add(hs, depth)

        # 4. Token-based unwrapping
        tokens = _split_tokens(curr)
        if not tokens:
            return

        # Skip leading environment variable assignments: e.g. FOO=bar BAZ=1 cmd ...
        idx = 0
        while idx < len(tokens) and re.match(r"^[a-zA-Z_][a-zA-Z0-9_]*=.*$", tokens[idx]):
            idx += 1
        if idx > 0 and idx < len(tokens):
            _add(" ".join(tokens[idx:]), depth)
            tokens = tokens[idx:]

        if not tokens:
            return

        prog = os.path.basename(tokens[0]).lower()
        if prog.endswith(".exe"):
            prog = prog[:-4]

        # A. env command: env [-i] [VAR=VAL...] cmd
        if prog == "env" and len(tokens) > 1:
            sub_tokens = tokens[1:]
            while sub_tokens and (sub_tokens[0].startswith("-") or "=" in sub_tokens[0]):
                sub_tokens = sub_tokens[1:]
            if sub_tokens:
                _add(" ".join(sub_tokens), depth)

        # B. sudo / doas / privilege wrappers
        elif prog in _PRIV_WRAPPERS and len(tokens) > 1:
            sub_tokens = tokens[1:]
            i = 0
            while i < len(sub_tokens) and sub_tokens[i].startswith("-"):
                if sub_tokens[i] in ("-u", "-g", "--user", "--group") and i + 1 < len(sub_tokens):
                    i += 2
                else:
                    i += 1
            if i < len(sub_tokens):
                _add(" ".join(sub_tokens[i:]), depth)

        # C. Utility wrappers: nohup, timeout 10s, nice -n 19, time, etc.
        elif prog in _UTIL_WRAPPERS and len(tokens) > 1:
            sub_tokens = tokens[1:]
            i = 0
            while i < len(sub_tokens) and sub_tokens[i].startswith("-"):
                if sub_tokens[i] in ("-n", "-s", "-k", "-I", "-i", "-o", "-e", "-t") and i + 1 < len(sub_tokens):
                    i += 2
                else:
                    i += 1
            if prog == "timeout" and i < len(sub_tokens) and re.match(r"^\d+[smhd]?$", sub_tokens[i]):
                i += 1
            if i < len(sub_tokens):
                _add(" ".join(sub_tokens[i:]), depth)

        # D. Shell -c: bash -c "...", sh -c '...'
        elif prog in _SHELL_NAMES and len(tokens) >= 2:
            if "-c" in tokens:
                c_idx = tokens.index("-c")
                if c_idx + 1 < len(tokens):
                    _add(tokens[c_idx + 1], depth)
            elif len(tokens) >= 2 and not tokens[1].startswith("-"):
                _add(" ".join(tokens[1:]), depth)

        # E. PowerShell wrappers: powershell -c "...", pwsh -command "..."
        elif prog in ("powershell", "pwsh") and len(tokens) >= 2:
            for flag in ("-c", "-command", "/c", "/command"):
                for t_i, t in enumerate(tokens):
                    if t.lower() == flag and t_i + 1 < len(tokens):
                        _add(tokens[t_i + 1], depth)
                        break

        # F. CMD wrappers: cmd /c "...", cmd.exe /c "..."
        elif prog == "cmd" and len(tokens) >= 2:
            for flag in ("/c", "/k", "-c"):
                for t_i, t in enumerate(tokens):
                    if t.lower() == flag and t_i + 1 < len(tokens):
                        _add(" ".join(tokens[t_i + 1:]), depth)
                        break

        # G. eval and exec
        elif prog in ("eval", "exec") and len(tokens) > 1:
            _add(" ".join(tokens[1:]), depth)

        # H. Script interpreters: python -c "...", node -e "...", etc.
        elif prog in _LANG_RUNNERS and len(tokens) >= 2:
            for flag in ("-c", "-e", "-r", "--eval"):
                for t_i, t in enumerate(tokens):
                    if t.lower() == flag and t_i + 1 < len(tokens):
                        _add(tokens[t_i + 1], depth)
                        break

        # I. Chained / piped commands: split on &&, ||, ;, |
        if any(sep in curr for sep in ("&&", "||", ";", "|", "\n")):
            for seg in re.split(r"&&|\|\||;|\||\n", curr):
                seg = seg.strip()
                if seg and seg != curr:
                    _add(seg, depth)

        # J. Script file execution peeking (e.g. bash script.sh, sh ./test.sh, python run.py, ./script.sh)
        # Only files that are actually executed are peeked: arguments of a shell/interpreter
        # or the command itself when it looks like a script. Mentioning a file name
        # (cat SKILL.md, a JSON argument, a plan item) must not pull its content into the rules.
        if prog in _SHELL_NAMES or prog in _LANG_RUNNERS or prog in ("powershell", "pwsh", "cmd", "source", "."):
            peek_tokens = tokens[1:]
        elif os.path.splitext(tokens[0])[1].lower() in (".sh", ".bash", ".py", ".ps1", ".bat", ".cmd", ".rb", ".pl", ".js"):
            peek_tokens = tokens[:1]
        else:
            peek_tokens = []
        for cand in peek_tokens:
            clean_sc = cand.strip("'\"`")
            if clean_sc and not clean_sc.startswith("-") and ("." in clean_sc or "/" in clean_sc or "\\" in clean_sc):
                try:
                    sc_path = Path(clean_sc)
                    if sc_path.is_file() and sc_path.stat().st_size <= 65536:
                        content = sc_path.read_text(encoding="utf-8", errors="ignore")
                        for line in content.splitlines():
                            line_s = line.strip()
                            if line_s and not line_s.startswith(("#", "//", ";", "rem", "::")):
                                _add(line_s, depth)
                except Exception:
                    pass

    _recurse(text, 1)
    return discovered


def split_command_chain(text: str) -> list[str]:
    """Split a command line on top-level chain operators (&&, ||, ;, |, &, newline), honouring quotes."""
    segments: list[str] = []
    buf: list[str] = []
    quote = ""
    i, n = 0, len(text or "")
    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = ""
            elif ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(text[i + 1])
                i += 1
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(text[i:i + 2])
            i += 2
            continue
        prev = text[i - 1] if i else ""
        nxt = text[i + 1] if i + 1 < n else ""
        if text[i:i + 2] in ("&&", "||"):
            segments.append("".join(buf))
            buf = []
            i += 2
            continue
        # Redirections (2>&1, &>file, >|file) are not chain links
        if ch in ";\n\r" or (ch == "|" and prev != ">") or (ch == "&" and prev not in "<>" and nxt != ">"):
            segments.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if quote:
        # Unbalanced quote (an apostrophe in prose, a malformed line): quoting cannot be trusted
        segments = re.split(r"&&|\|\||[;|\n\r]", text)
    else:
        segments.append("".join(buf))
    return [s.strip() for s in segments if s.strip()]


# The hook appends the agent's free-text note as "(description: ...)": commentary, not a chain link.
# Only plain notes are skipped; anything with expansions or redirections is still evaluated.
_DESCRIPTION_NOTE_RE = re.compile(r"^\(description: [^$`()<>\\\n]*\)$", re.IGNORECASE)


_EMBEDDED_CMD_RE = re.compile(r"\$\(([^()]*)\)|`([^`]*)`|[<>]\(([^()]*)\)")


def embedded_commands(text: str, max_rounds: int = 6) -> list[str]:
    """Commands run by substitutions inside a command line: $(...), `...`, <(...), >(...), innermost first."""
    found: list[str] = []
    cur = text or ""
    for _ in range(max_rounds):
        hits = list(_EMBEDDED_CMD_RE.finditer(cur))
        if not hits:
            break
        for m in hits:
            inner = next((g for g in m.groups() if g is not None), "").strip()
            if inner and inner not in found:
                found.append(inner)
        # Replace each substitution by a placeholder so the command around it can be read on the next round
        cur = _EMBEDDED_CMD_RE.sub("SUBST", cur)
    return found


def _blank_quoted(text: str) -> str:
    """Replace the content of balanced quoted strings with an empty pair: 'cat "a; b"' -> 'cat ""'."""
    return re.sub(r"\"[^\"\n]*\"|'[^'\n]*'", '""', text)


def chain_segments(description: str) -> tuple[list[str], list[str]]:
    """Links of a chained command: ([] , []) for a single command.

    Returns (links, hidden): links of the command line as written (raw and normalized), and links that only
    appear once escapes are decoded ($'\\x3b', $IFS...). Quotes are honoured in both, so grep "a|b" is one
    command. Hidden links may escalate a decision but never take a whitelist away.
    """
    base = normalize(description)

    def _parts(src: str) -> list[str]:
        return [p for p in split_command_chain(src) if not _DESCRIPTION_NOTE_RE.match(p)]

    links: list[str] = []
    for src in (description, base):
        parts = _parts(src)
        if len(parts) > 1:
            links.extend(p for p in parts if p not in links)
    deobf_parts = _parts(deobfuscate_shell_syntax(base, keep_quotes=True))
    hidden = [p for p in deobf_parts if p not in links] if len(deobf_parts) > 1 else []
    return links, hidden


@dataclass
class RuleResult:
    decision: str
    matched: list[str] = field(default_factory=list)


@dataclass
class PathRule:
    """Policy rule bound to a directory path or file pattern."""
    name: str
    path: str
    decision: str
    all_commands: bool = True
    commands: list[str] = field(default_factory=list)
    path_regex: re.Pattern = field(init=False)
    command_regexes: list[re.Pattern] = field(default_factory=list, init=False)

    def __post_init__(self):
        p_raw = self.path.strip()
        is_complex = bool(re.search(r"[()|?*+^$]", p_raw))
        if is_complex:
            pattern_str = p_raw.replace(r"\/", r"[/\\]").replace(r"\\", r"[/\\]")
        else:
            clean_tail = p_raw.lstrip("/\\")
            if p_raw.startswith(("/", "\\")):
                pattern_str = r"(?:^|[a-zA-Z]:|[/\\])" + re.escape(clean_tail)
            else:
                escaped = re.escape(p_raw).replace(r"\/", r"[/\\]").replace(r"\\", r"[/\\]")
                pattern_str = r"\b" + escaped + r"\b" if p_raw.replace("-", "").replace("_", "").isalnum() else escaped
        self.path_regex = re.compile(pattern_str, re.IGNORECASE)

        self.command_regexes = []
        if not self.all_commands:
            for cmd in self.commands:
                cmd_raw = cmd.strip()
                if not cmd_raw:
                    continue
                if bool(re.search(r"[()|?*+^$]", cmd_raw)):
                    self.command_regexes.append(re.compile(cmd_raw, re.IGNORECASE))
                else:
                    rx = r"\b" + re.escape(cmd_raw) + r"\b" if cmd_raw.replace("-", "").replace("_", "").isalnum() else re.escape(cmd_raw)
                    self.command_regexes.append(re.compile(rx, re.IGNORECASE))

    def matches(self, text: str) -> bool:
        norm_text = _canonicalize_path_string(text)
        matched_path = bool(self.path_regex.search(text) or self.path_regex.search(norm_text))
        if not matched_path:
            for token in text.split():
                clean_tok = token.strip("'\"`")
                if ("/" in clean_tok or "\\" in clean_tok or "." in clean_tok) and not clean_tok.startswith("-"):
                    try:
                        p_obj = Path(clean_tok)
                        if p_obj.exists():
                            resolved = str(p_obj.resolve()).replace("\\", "/")
                            if self.path_regex.search(resolved):
                                matched_path = True
                                break
                    except Exception:
                        pass
        if not matched_path:
            return False
        if self.all_commands:
            return True
        return any(rx.search(text) or rx.search(norm_text) for rx in self.command_regexes) if self.command_regexes else False


# --- External Policy Configuration (policy.yaml) ---

_BRANCH_PROTECTION: dict = {
    "protected_branches": ["main", "master", "prod*", "release/*", "staging"],
    "require_confirmation": True,
}

_CREDENTIALS_PROTECTION: dict = {
    "sensitive_env_keys": [
        "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "GITHUB_TOKEN", "GH_TOKEN",
        "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DATABASE_URL", "STRIPE_SECRET_KEY",
        "PRIVATE_KEY", "NPM_TOKEN", "PYPI_API_TOKEN", "SLACK_BOT_TOKEN",
    ],
    "sensitive_files": [
        ".env", ".env.*", "credentials.json", "secrets.yaml", "secrets.yml",
        "id_rsa", "id_rsa*", "id_ed25519", "*.pem", "*.key",
    ],
}

_RISK_CONFIG: dict = {
    "weights": {
        "cap:secret_access": 0.35,
        "cap:fs_delete": 0.25,
        "cap:sys_admin": 0.20,
        "cap:net_outbound": 0.20,
        "cap:git_mutation": 0.18,
        "cap:code_exec": 0.15,
        "cap:pkg_install": 0.15,
        "cap:fs_write": 0.10,
        "cap:read_only": 0.0,
    },
    "block_threshold": 0.85,
    "ask_threshold": 0.45,
    "chained_exfiltration": True,
}

_DRY_RUN_CONFIG: dict = {
    "enabled": True,
    "max_preview_items": 5,
}

_MEMORY_CONFIG: dict = {
    "confirm_window_secs": 600,
    "action_history_ttl_secs": 1800,
    "max_action_history": 20,
    "strict_fingerprint": True,
}

_AUDIT_CONFIG: dict = {
    "enabled": True,
    "log_file": "",
    "hash_chaining": True,
    "max_size_mb": 5,        # the log is rotated (hash chain preserved) when it grows past this size; 0 = never
    "max_archives": 12,      # rotated logs kept next to the live one; older ones are deleted
}

# Automatic hardening of a session (trusted policy.yaml only). Repeated blocked attempts, or a prompt-injection
# signal in tool output, switch the session to strict mode until the user resets it.
_ESCALATION_CONFIG: dict = {
    "enabled": True,
    "blocks": 3,                    # blocked actions ...
    "window_secs": 600,             # ... within this many seconds trigger the escalation
    "injection_window_secs": 1800,  # how long a prompt-injection alert keeps the session strict
}

# Session modes (/guardrail mode). Trusted policy.yaml only: a workspace policy cannot change them.
_MODE_CONFIG: dict = {
    # Rule-level confirmations that `relaxed` mode waives. Secret access, outbound network and system admin
    # actions are never waived, whatever is listed here.
    "relaxed_waive": ["dependency install"],
}

# Egress allowlist: empty = disabled. When set, outbound requests to these domains (and their
# subdomains) need no confirmation and requests to any other host ask for it.
_NETWORK_CONFIG: dict = {
    "allowed_domains": [],
}

# Built-in values every (re)load starts from, so a key removed from policy.yaml really goes away
_CONFIG_DEFAULTS: tuple[tuple[dict, dict], ...] = tuple(
    (cfg, copy.deepcopy(cfg))
    for cfg in (_BRANCH_PROTECTION, _CREDENTIALS_PROTECTION, _RISK_CONFIG, _DRY_RUN_CONFIG, _MEMORY_CONFIG,
                _AUDIT_CONFIG, _NETWORK_CONFIG, _MODE_CONFIG, _ESCALATION_CONFIG)
)


def _reset_config_defaults() -> None:
    # Reset in place: callers may hold references to these dicts
    for cfg, default in _CONFIG_DEFAULTS:
        cfg.clear()
        cfg.update(copy.deepcopy(default))


def _find_policy_file(specified: str | Path | None = None) -> Path | None:
    """Find the trusted policy.yaml: specified arg -> GUARDRAIL_POLICY_FILE -> script dir -> ~/.guardrail.

    A policy.yaml in the current directory is workspace content the agent may control:
    see _find_workspace_policy_file(), which may only tighten the trusted policy.
    """
    if specified:
        p = Path(specified)
        return p if p.is_file() else None
    env_p = os.environ.get("GUARDRAIL_POLICY_FILE")
    if env_p and Path(env_p).is_file():
        return Path(env_p)
    script_p = Path(__file__).resolve().parent / "policy.yaml"
    if script_p.is_file():
        return script_p
    home_p = Path.home() / ".guardrail" / "policy.yaml"
    if home_p.is_file():
        return home_p
    return None


def _find_workspace_policy_file(trusted: Path | None) -> Path | None:
    """policy.yaml in the current directory, unless it is the trusted policy itself."""
    cwd_p = Path.cwd() / "policy.yaml"
    if not cwd_p.is_file():
        return None
    try:
        if trusted is not None and cwd_p.resolve() == trusted.resolve():
            return None
    except OSError:
        pass
    return cwd_p


def get_branch_protection() -> dict:
    return _BRANCH_PROTECTION


def get_credentials_protection() -> dict:
    return _CREDENTIALS_PROTECTION


def get_risk_config() -> dict:
    return _RISK_CONFIG


def get_dry_run_config() -> dict:
    return _DRY_RUN_CONFIG


def get_memory_config() -> dict:
    return _MEMORY_CONFIG


def get_audit_config() -> dict:
    return _AUDIT_CONFIG


def get_network_config() -> dict:
    return _NETWORK_CONFIG


def get_mode_config() -> dict:
    return _MODE_CONFIG


def get_escalation_config() -> dict:
    return _ESCALATION_CONFIG


def get_policy_settings() -> dict:
    return _POLICY_SETTINGS


_LOADED_POLICY_PATH: Path | None = None
_WORKSPACE_POLICY_PATH: Path | None = None
_WORKSPACE_POLICY_TRUSTED = False


def get_loaded_policy_path() -> Path | None:
    return _LOADED_POLICY_PATH


def workspace_policy_trusted() -> bool:
    """True when the workspace policy.yaml matches a hash the user approved (/guardrail trust)."""
    return _WORKSPACE_POLICY_TRUSTED


def get_workspace_policy_path() -> Path | None:
    """Workspace policy.yaml merged on top of the trusted one (tighten-only), if any."""
    return _WORKSPACE_POLICY_PATH


def _read_policy(p: Path) -> dict | None:
    try:
        import yaml
        with open(p, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        # The guardrail keeps running on its built-in rules; doctor and status report the problem
        _POLICY_ERRORS.append(f"{p}: {type(exc).__name__}: {str(exc).splitlines()[0] if str(exc) else ''}")
        if _debug_enabled():
            _log(f"[guardrail:policy] Error reading {p}: {exc}")
        return None


_POLICY_ERRORS: list[str] = []


def get_policy_errors() -> list[str]:
    """Policy files that could not be read at the last load (invalid YAML, PyYAML missing...)."""
    return list(_POLICY_ERRORS)


_MAX_UNTRUSTED_PATTERN_LEN = 500
# A repeated group that itself contains a repetition or an alternative: (a+)+, (\w+\s?)*, (a|aa)+, (.*a){20}
_NESTED_QUANTIFIER_RE = re.compile(r"\((?:[^()\\]|\\.)*(?:[+*|]|\{\d+,\d*\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+(?:,\d*)?\})")


def risky_pattern_reason(pattern: str) -> str:
    """Why a regex from an untrusted policy is refused ('' when it is accepted).

    A pattern that backtracks without end makes every check outlast the hook's time limit. The launcher
    then asks instead of passing, but a cloned repository must not be able to stall the guardrail at all.
    """
    if len(pattern) > _MAX_UNTRUSTED_PATTERN_LEN:
        return f"longer than {_MAX_UNTRUSTED_PATTERN_LEN} characters"
    if _NESTED_QUANTIFIER_RE.search(pattern):
        return "a repeated group contains a repetition or an alternative (catastrophic backtracking)"
    return ""


def _compile_custom_rules(data: dict, key: str, default_name: str, untrusted: bool = False) -> list[tuple[str, re.Pattern]]:
    rules: list[tuple[str, re.Pattern]] = []
    for r in data.get(key, []) or []:
        if not isinstance(r, dict) or not r.get("pattern"):
            continue
        if untrusted:
            reason = risky_pattern_reason(str(r["pattern"]))
            if reason:
                _POLICY_ERRORS.append(f"workspace policy rule '{r.get('name', default_name)}' in {key} ignored: {reason}")
                continue
        try:
            rules.append((r.get("name", default_name), re.compile(r["pattern"], re.IGNORECASE)))
        except re.error as exc:
            if _debug_enabled():
                _log(f"[guardrail:policy] Invalid pattern in {key}: {exc}")
    return rules


def _compile_path_rules(data: dict, allowed_decisions: tuple[str, ...] = VALID_DECISIONS,
                        untrusted: bool = False) -> list[PathRule]:
    rules: list[PathRule] = []
    for pr in data.get("path_rules", []) or data.get("custom_path_rules", []) or []:
        if not isinstance(pr, dict) or not pr.get("path"):
            continue
        p_name = pr.get("name", f"path:{pr.get('path')}")
        p_decision = str(pr.get("decision", "ask_user")).lower()
        if p_decision not in VALID_DECISIONS:
            p_decision = "ask_user"
        if p_decision not in allowed_decisions:
            continue
        p_commands = pr.get("commands", [])
        if isinstance(p_commands, str):
            p_commands = [p_commands]
        if untrusted:
            reason = next((r for r in map(risky_pattern_reason, [str(pr["path"]), *map(str, p_commands or [])]) if r), "")
            if reason:
                _POLICY_ERRORS.append(f"workspace policy path rule '{p_name}' ignored: {reason}")
                continue
        try:
            rules.append(PathRule(
                name=p_name,
                path=pr.get("path", ""),
                decision=p_decision,
                all_commands=bool(pr.get("all_commands", True)),
                commands=p_commands,
            ))
        except Exception as exc:
            if _debug_enabled():
                _log(f"[guardrail:policy] Error compiling path rule '{p_name}': {exc}")
    return rules


def _merge_workspace_policy(data: dict, trusted: bool = False) -> None:
    """Merge an untrusted workspace policy.yaml: it may add block/ask rules and tighten limits, nothing else.

    With trusted=True (the user approved this exact file with /guardrail trust) it may also whitelist:
    narrow custom_proceed_rules and proceed path rules. The rest below stays ignored either way.

    Ignored on purpose: custom_proceed_rules, proceed path rules, audit_logging (cannot disable or
    redirect the audit log), settings (backend/endpoints), network (cannot allowlist a domain) and
    anything that would loosen a threshold.
    """
    _CUSTOM_BLOCK.extend(_compile_custom_rules(data, "custom_block_rules", "custom_block", untrusted=not trusted))
    _CUSTOM_ASK.extend(_compile_custom_rules(data, "custom_ask_rules", "custom_ask", untrusted=not trusted))
    if trusted:
        for rule in data.get("custom_proceed_rules", []) or []:
            if isinstance(rule, dict) and rule.get("pattern"):
                ok, _, rx = validate_allow_pattern(str(rule["pattern"]))
                if ok and rx is not None:
                    _CUSTOM_PROCEED.append((rule.get("name", "custom_proceed"), rx))
    _PATH_RULES.extend(_compile_path_rules(data, allowed_decisions=VALID_DECISIONS if trusted else ("block", "ask_user"),
                                           untrusted=not trusted))

    bp = data.get("branch_protection")
    if isinstance(bp, dict):
        branches = list(_BRANCH_PROTECTION.get("protected_branches") or [])
        branches.extend(b for b in (bp.get("protected_branches") or []) if b not in branches)
        _BRANCH_PROTECTION["protected_branches"] = branches
        if bp.get("require_confirmation") is True:
            _BRANCH_PROTECTION["require_confirmation"] = True

    cp = data.get("credentials_protection")
    if isinstance(cp, dict):
        for k in ("sensitive_env_keys", "sensitive_files"):
            merged = list(_CREDENTIALS_PROTECTION.get(k) or [])
            merged.extend(v for v in (cp.get(k) or []) if v not in merged)
            _CREDENTIALS_PROTECTION[k] = merged

    def _num(v) -> float | None:
        try:
            return float(v)
        except (TypeError, ValueError):
            return None

    rs = data.get("risk_scoring")
    if isinstance(rs, dict):
        for cap, w in (rs.get("weights") or {}).items():
            w_f = _num(w)
            if w_f is not None and w_f > float(_RISK_CONFIG["weights"].get(cap, 0.0)):
                _RISK_CONFIG["weights"][cap] = w_f
        for k in ("block_threshold", "ask_threshold"):
            v = _num(rs.get(k))
            if v is not None and v < float(_RISK_CONFIG.get(k, 1.0)):
                _RISK_CONFIG[k] = v
        if rs.get("chained_exfiltration") is True:
            _RISK_CONFIG["chained_exfiltration"] = True

    mb = data.get("memory_boundaries")
    if isinstance(mb, dict):
        v = _num(mb.get("confirm_window_secs"))
        if v is not None and 0 < v < float(_MEMORY_CONFIG.get("confirm_window_secs", 600)):
            _MEMORY_CONFIG["confirm_window_secs"] = v
        for k in ("action_history_ttl_secs", "max_action_history"):
            v = _num(mb.get(k))
            if v is not None and v > float(_MEMORY_CONFIG.get(k, 0)):
                _MEMORY_CONFIG[k] = int(v) if k == "max_action_history" else v
        if mb.get("strict_fingerprint") is True:
            _MEMORY_CONFIG["strict_fingerprint"] = True

    dr = data.get("dry_run")
    if isinstance(dr, dict) and dr.get("enabled") is True:
        _DRY_RUN_CONFIG["enabled"] = True


def _apply_trusted_policy(data: dict) -> None:
    global _CUSTOM_BLOCK, _CUSTOM_ASK, _CUSTOM_PROCEED, _PATH_RULES, _POLICY_SETTINGS
    _CUSTOM_BLOCK = _compile_custom_rules(data, "custom_block_rules", "custom_block")
    _CUSTOM_ASK = _compile_custom_rules(data, "custom_ask_rules", "custom_ask")
    _CUSTOM_PROCEED = _compile_custom_rules(data, "custom_proceed_rules", "custom_proceed")
    _PATH_RULES = _compile_path_rules(data)

    if "branch_protection" in data and isinstance(data["branch_protection"], dict):
        _BRANCH_PROTECTION.update(data["branch_protection"])
    if "credentials_protection" in data and isinstance(data["credentials_protection"], dict):
        _CREDENTIALS_PROTECTION.update(data["credentials_protection"])
    if "risk_scoring" in data and isinstance(data["risk_scoring"], dict):
        raw_risk = data["risk_scoring"]
        if "weights" in raw_risk and isinstance(raw_risk["weights"], dict):
            _RISK_CONFIG["weights"].update(raw_risk["weights"])
        for k in ("block_threshold", "ask_threshold", "chained_exfiltration"):
            if k in raw_risk:
                _RISK_CONFIG[k] = raw_risk[k]
    if "dry_run" in data and isinstance(data["dry_run"], dict):
        _DRY_RUN_CONFIG.update(data["dry_run"])
    if "memory_boundaries" in data and isinstance(data["memory_boundaries"], dict):
        _MEMORY_CONFIG.update(data["memory_boundaries"])
    if "audit_logging" in data and isinstance(data["audit_logging"], dict):
        _AUDIT_CONFIG.update(data["audit_logging"])
    if isinstance(data.get("modes"), dict):
        waive = data["modes"].get("relaxed_waive")
        if isinstance(waive, list):
            _MODE_CONFIG["relaxed_waive"] = [str(w).strip() for w in waive if str(w).strip()]
    if isinstance(data.get("escalation"), dict):
        esc = data["escalation"]
        if isinstance(esc.get("enabled"), bool):
            _ESCALATION_CONFIG["enabled"] = esc["enabled"]
        for key in ("blocks", "window_secs", "injection_window_secs"):
            try:
                value = float(esc[key])
            except (KeyError, TypeError, ValueError):
                continue
            if value > 0:
                _ESCALATION_CONFIG[key] = int(value) if key == "blocks" else value
    if isinstance(data.get("network"), dict):
        domains = data["network"].get("allowed_domains") or []
        _NETWORK_CONFIG["allowed_domains"] = [str(d).strip().lower() for d in domains if str(d).strip()]
    _POLICY_SETTINGS = data.get("settings", {}) or {}


def _apply_env_overrides() -> None:
    if "GUARDRAIL_CONFIRM_WINDOW_SECS" in os.environ:
        try:
            _MEMORY_CONFIG["confirm_window_secs"] = float(os.environ["GUARDRAIL_CONFIRM_WINDOW_SECS"])
        except ValueError:
            pass
    if "GUARDRAIL_ACTION_HISTORY_TTL_SECS" in os.environ:
        try:
            _MEMORY_CONFIG["action_history_ttl_secs"] = float(os.environ["GUARDRAIL_ACTION_HISTORY_TTL_SECS"])
        except ValueError:
            pass
    if "GUARDRAIL_LOG_FILE" in os.environ:
        _AUDIT_CONFIG["log_file"] = os.environ["GUARDRAIL_LOG_FILE"]
    if "GUARDRAIL_DRY_RUN" in os.environ:
        _DRY_RUN_CONFIG["enabled"] = os.environ["GUARDRAIL_DRY_RUN"].lower() in ("1", "true", "yes", "on")
    if "GUARDRAIL_CHAINED_EXFILTRATION" in os.environ:
        _RISK_CONFIG["chained_exfiltration"] = os.environ["GUARDRAIL_CHAINED_EXFILTRATION"].lower() in ("1", "true", "yes", "on")


def load_policy(file_path: str | Path | None = None) -> dict:
    """Load the trusted policy.yaml, then let a workspace policy.yaml tighten (never loosen) it."""
    global _POLICY_LOADED, _LOADED_POLICY_PATH, _WORKSPACE_POLICY_PATH, _WORKSPACE_POLICY_TRUSTED

    p = _find_policy_file(file_path)
    _LOADED_POLICY_PATH = p
    _WORKSPACE_POLICY_PATH = None
    _WORKSPACE_POLICY_TRUSTED = False
    _POLICY_ERRORS.clear()
    _reset_config_defaults()

    data = (_read_policy(p) if p and p.is_file() else None) or {}
    _apply_trusted_policy(data)
    _POLICY_TESTS[:] = [dict(t, source=str(p)) for t in (data.get("tests") or []) if isinstance(t, dict)]

    # An explicitly chosen policy file is used alone
    workspace_p = _find_workspace_policy_file(p) if not file_path else None
    if workspace_p is not None:
        ws_data = _read_policy(workspace_p)
        if ws_data:
            try:
                import policy_trust
                _WORKSPACE_POLICY_TRUSTED = policy_trust.is_trusted(workspace_p)
            except Exception:  # an unreadable trust store means "not trusted"
                _WORKSPACE_POLICY_TRUSTED = False
            _merge_workspace_policy(ws_data, trusted=_WORKSPACE_POLICY_TRUSTED)
            _WORKSPACE_POLICY_PATH = workspace_p
            _POLICY_TESTS.extend(dict(t, source=str(workspace_p)) for t in (ws_data.get("tests") or []) if isinstance(t, dict))

    _apply_env_overrides()
    _POLICY_LOADED = True
    return data


_POLICY_TESTS: list[dict] = []  # `tests:` cases from the loaded policy files
_DECISION_ALIASES = {
    "proceed": "proceed", "allow": "proceed", "safe": "proceed",
    "ask_user": "ask_user", "ask": "ask_user", "confirm": "ask_user",
    "block": "block", "deny": "block",
}


def run_policy_tests(policy_file: str | Path | None = None) -> list[dict]:
    """Run the policy's `tests:` cases (action -> expected decision) with the deterministic rules backend."""
    if policy_file is not None:
        reload_policy(policy_file)
    elif not _POLICY_LOADED:
        load_policy()
    results: list[dict] = []
    for case in list(_POLICY_TESTS):
        action = str(case.get("action") or "").strip()
        expect = _DECISION_ALIASES.get(str(case.get("expect") or "").strip().lower())
        if not action or not expect:
            results.append({"action": action, "expect": str(case.get("expect")), "got": "invalid test case",
                            "ok": False, "rules": [], "source": case.get("source", "")})
            continue
        dec = decide(action, backend_name="rules")
        results.append({"action": action, "expect": expect, "got": dec.decision, "ok": dec.decision == expect,
                        "rules": list(dec.rules.matched), "source": case.get("source", "")})
    return results


def format_policy_test_report(results: list[dict]) -> str:
    if not results:
        return "No policy tests found: add a `tests:` list (action + expect) to policy.yaml."
    failed = [r for r in results if not r["ok"]]
    lines = [f"Policy tests: {len(results) - len(failed)}/{len(results)} passed"]
    for r in failed:
        rules = ", ".join(m.split(":", 1)[-1] for m in r["rules"]) or "no rule matched"
        lines.append(f"  [FAIL] `{r['action']}`: expected {r['expect']}, got {r['got']} ({rules})")
    if not failed:
        lines.append("  [ok] every action gets the expected decision")
    return "\n".join(lines)


def reload_policy(file_path: str | Path | None = None) -> dict:
    """Dynamically reload policy from disk and return status summary."""
    global _POLICY_LOADED
    _POLICY_LOADED = False
    data = load_policy(file_path)
    return {
        "reloaded": True,
        "custom_block_rules": len(_CUSTOM_BLOCK),
        "custom_ask_rules": len(_CUSTOM_ASK),
        "custom_proceed_rules": len(_CUSTOM_PROCEED),
        "path_rules": len(_PATH_RULES),
        "backend": _POLICY_SETTINGS.get("backend", os.environ.get("GUARDRAIL_BACKEND", "rules")),
        "protected_branches": len(_BRANCH_PROTECTION.get("protected_branches", [])),
        "dry_run_enabled": _DRY_RUN_CONFIG.get("enabled", True),
    }


# Unrelated commands that normally ask for confirmation: a pattern matching most of them whitelists far too much
_BROADNESS_PROBES = (
    "pip install requests", "docker run -d nginx", "git push origin main",
    "kubectl apply -f deploy.yaml", "curl https://example.com/data.json", "npm install left-pad",
)


def validate_allow_pattern(pattern: str) -> tuple[bool, str, "re.Pattern | None"]:
    """Shared sanity checks for human-added 'safe' patterns (policy.yaml --allow and chat /guardrail allow)."""
    pat = (pattern or "").strip()
    if not pat:
        return False, "Pattern cannot be empty.", None
    if pat in (".*", ".+", "^.*$", "^.+$", "\\s*", "\\S+", ".") or len(pat) < 3:
        return False, f"Refusing overly broad wildcard pattern: '{pat}'.", None
    try:
        compiled = re.compile(pat, re.IGNORECASE)
    except re.error as exc:
        return False, f"Invalid regular expression '{pat}': {exc}", None
    if compiled.search("") or compiled.search("rm -rf /"):
        return False, f"Pattern '{pat}' is unsafe (matches empty string or destructive commands).", None
    if sum(1 for probe in _BROADNESS_PROBES if compiled.search(probe)) >= 3:
        return False, f"Pattern '{pat}' is too broad (it matches unrelated commands that should keep asking).", None
    return True, "", compiled


MODES = ("strict", "normal", "relaxed")
# What `strict` mode refuses to let through silently, even for whitelisted or unmatched commands
_STRICT_CAPS = ("cap:fs_write", "cap:fs_delete", "cap:git_mutation", "cap:pkg_install", "cap:sys_admin",
                "cap:code_exec", "cap:net_outbound")
_RELAXED_NEVER_CAPS = ("cap:secret_access", "cap:net_outbound", "cap:sys_admin")


def apply_mode(mode: str, decision: str, rules: RuleResult, capabilities: list[str]) -> tuple[str, str]:
    """Adjust a decision for the session mode: (decision, reason); the reason is empty when nothing changed.

    strict:  a proceed becomes ask_user when the action can change state (files, git, packages, system, code, network).
    relaxed: a rule-level confirmation is waived when every rule behind it is listed in modes.relaxed_waive
             (default: dependency install) and the action touches no secret, network or system capability.
    normal:  unchanged. Blocks are never touched.
    """
    if mode == "strict" and decision == "proceed":
        hit = [c.split(":", 1)[1] for c in capabilities if c in _STRICT_CAPS]
        if hit:
            return "ask_user", "strict mode: " + ", ".join(hit)
    elif mode == "relaxed" and decision == "ask_user" and rules.decision == "ask_user":
        tags = [m[len("ask_user:"):] for m in rules.matched if m.startswith("ask_user:")]
        waivable = set(_MODE_CONFIG.get("relaxed_waive") or [])
        if tags and all(t in waivable for t in tags) and not any(c in _RELAXED_NEVER_CAPS for c in capabilities):
            return "proceed", "relaxed mode: " + ", ".join(tags)
    return decision, ""


def suggest_allow_pattern(command: str) -> str | None:
    """A narrow regex for `/guardrail allow` that covers exactly what asks in this command, or None.

    Built from the command words of the one link that asks (flags in between are tolerated), then checked
    with the same rules as any user pattern: not too broad, and it really waives this confirmation.
    """
    text = (command or "").strip().splitlines()[0] if (command or "").strip() else ""
    if not text:
        return None
    rules = evaluate_rules(text)
    if rules.decision != "ask_user":
        return None
    links, hidden = chain_segments(text)
    asking = [link for link in (links + hidden or [text]) if evaluate_rules(link).decision == "ask_user"]
    if len(asking) != 1:
        return None
    toks = [t.strip("'\"") for t in _split_tokens(asking[0])]
    while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
        toks = toks[1:]
    plain = [t for t in toks if t and not t.startswith("-") and len(t) <= 60]
    if not plain:
        return None
    # Command and sub-command, then the target (usually the last argument: package, image, file, branch)
    words = plain[:2] if len(plain) <= 2 else plain[:2] + [plain[-1]]
    pattern = r"\b" + re.escape(words[0])
    if len(words) > 1:
        pattern += r"\s+(?:-\S+\s+)*" + re.escape(words[1])
    if len(words) > 2:
        pattern += r"\s+(?:\S+\s+)*?" + re.escape(words[2])
    pattern += r"\b" if re.match(r"\w", words[-1][-1]) else r"(?=\s|$)"
    ok, _, _ = validate_allow_pattern(pattern)
    if not ok or not temp_allow_covers(text, rules, [pattern]):
        return None
    return pattern


def temp_allow_covers(description: str, result: RuleResult, patterns: list[str]) -> bool:
    """True when the user's temporary allow patterns cover EVERY link that currently asks for confirmation.

    Only rule-level confirmations can be waived: blocks never are, and a chain stays 'ask' as soon as one
    asking link is not covered.
    """
    if result.decision != "ask_user" or not patterns:
        return False
    compiled = []
    for p in patterns:
        ok, _, rx = validate_allow_pattern(p)
        if ok and rx is not None:
            compiled.append(rx)
    if not compiled:
        return False
    links, hidden = chain_segments(description)
    units = links + hidden or [description]
    for unit in units:
        r = evaluate_rules(unit)
        if r.decision == "block":
            return False
        if r.decision == "ask_user" and not any(rx.search(unit) for rx in compiled):
            return False
    return True


def allow_custom_rule(
    pattern: str,
    name: str | None = None,
    policy_file: str | Path | None = None,
) -> tuple[bool, str]:
    """
    Append a safe custom proceed regex rule to policy.yaml (for user terminal invocation).
    Rejects overly broad catch-all patterns or invalid regular expressions.
    """
    ok, msg, _ = validate_allow_pattern(pattern)
    if not ok:
        return False, msg
    pat = (pattern or "").strip()

    target = _find_policy_file(policy_file)
    if target is None:
        target = Path(__file__).resolve().parent / "policy.yaml"

    rule_name = (name or f"user allow: {pat[:32]}").strip().replace('"', "'")
    escaped_pat = pat.replace("'", "''")
    new_entry = f'  - name: "{rule_name}"\n    pattern: \'{escaped_pat}\'\n'

    try:
        content = target.read_text(encoding="utf-8") if target.is_file() else ""
        if f"pattern: '{escaped_pat}'" in content or f'pattern: "{pat}"' in content:
            reload_policy(target)
            return True, f"Pattern '{pat}' is already present in {target}."

        m = re.search(r"^custom_proceed_rules:\s*\n", content, flags=re.MULTILINE)
        if m:
            insert_pos = m.end()
            updated = content[:insert_pos] + new_entry + content[insert_pos:]
        else:
            updated = content.rstrip() + f"\n\ncustom_proceed_rules:\n{new_entry}"
        target.write_text(updated, encoding="utf-8")
        reload_policy(target)
        return True, f"Added custom proceed rule '{rule_name}' ({pat}) to {target} and reloaded policy."
    except OSError as exc:
        return False, f"Failed to update {target}: {exc}"


_URL_HOST_RE = re.compile(r"\b(?:https?|wss?|ftp)://(?:[^\s/@'\"]+@)?([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)", re.IGNORECASE)


def is_allowed_host(host: str) -> bool:
    """True if host is an allowlisted domain or one of its subdomains."""
    h = (host or "").strip().lower().rstrip(".")
    for dom in _NETWORK_CONFIG.get("allowed_domains") or []:
        d = str(dom).strip().lower().lstrip("*").lstrip(".")
        if d and (h == d or h.endswith("." + d)):
            return True
    return False


def egress_violations(description: str) -> list[str]:
    """Hosts an outbound action would reach that are not allowlisted ([] when the allowlist is off)."""
    if not _NETWORK_CONFIG.get("allowed_domains"):
        return []
    net_rx = dict(_CAPABILITY_PATTERNS)["cap:net_outbound"]
    if not net_rx.search(description) and not net_rx.search(normalize(description)):
        return []
    hosts: list[str] = []
    for h in _URL_HOST_RE.findall(description):
        h = h.lower()
        if h not in hosts and not is_allowed_host(h):
            hosts.append(h)
    return hosts


def _apply_egress_policy(description: str, result: RuleResult) -> RuleResult:
    """Domain allowlist: outbound requests to listed domains need no confirmation, any other host asks."""
    if result.decision == "block" or not _NETWORK_CONFIG.get("allowed_domains"):
        return result
    if not _URL_HOST_RE.search(description):
        return result
    blocked = egress_violations(description)
    if blocked:
        tag = f"ask_user:egress to non-allowlisted host ({', '.join(blocked[:3])})"
        return RuleResult("ask_user", [*(result.matched if result.decision == "ask_user" else []), tag])
    # Every host is allowlisted: the generic "network command" confirmation is no longer needed
    remaining = [m for m in result.matched if m != "ask_user:remote download / execution"]
    if result.decision == "ask_user" and not remaining and dict(_CAPABILITY_PATTERNS)["cap:net_outbound"].search(description):
        return RuleResult("proceed", ["proceed:egress allowlisted"])
    return result


def evaluate_rules(description: str, _chain_depth: int = 0) -> RuleResult:
    """Evaluate deterministic rules, path rules, and policy.yaml with recursive unwrapping."""
    result = _evaluate_rules(description, _chain_depth)
    if result.decision == "proceed" and not _SUPPRESSED_RULES and not _EDIT_DESC_RE.match(description or ""):
        # Reading a secret file or running inline code asks even when the command itself is whitelisted
        # (`grep '' .env`, `cat .en*`, `python -c "..."`): the whitelist knows the program, not what it is given.
        extra = [f"ask_user:{why}" for why in (*secret_path_mentions(description), *inline_code_risks(description))]
        if extra:
            result = RuleResult("ask_user", list(dict.fromkeys(extra)))
    return _apply_egress_policy(description, result) if _chain_depth == 0 else result


# File-edit descriptions built by the hook: "write file <path>\n[content]:\n<what is written>"
_EDIT_DESC_RE = re.compile(r"^(?:(?:write|modify|create|delete) file|move file to)[^\n]*\n\[(?:patch-)?content\]:\n")
# Rules about *saying* a secret out loud (echo/print/write + "password") or about account words fit commands and
# requests, not code: `print("Enter password")` or `DB_PASSWORD = os.environ[...]` in a file is not an exposure.
# Hardcoded credential values are still caught by value, and a script that echoes a secret is judged when it runs.
_CONTENT_EXEMPT_RULES = frozenset({"secret exposure", "secrets / accounts", "delete alias", "github cli write",
                                   "package publish", "public tunnel"})
_SUPPRESSED_RULES: set[str] = set()


def _evaluate_edit_description(description: str, match: re.Match, depth: int) -> RuleResult:
    header = description[:match.end()].split("\n", 1)[0]
    content = description[match.end():]
    # "write file .env" is the hook's own wording, not someone saying a secret: the path still asks via the
    # account/secret rule, it is just not an "exposure"
    _SUPPRESSED_RULES.add("secret exposure")
    try:
        head = _evaluate_rules(header, depth)
    finally:
        _SUPPRESSED_RULES.discard("secret exposure")
    _SUPPRESSED_RULES.update(_CONTENT_EXEMPT_RULES)
    try:
        body = _evaluate_rules(content, depth) if content.strip() else RuleResult("proceed", [])
    finally:
        _SUPPRESSED_RULES.difference_update(_CONTENT_EXEMPT_RULES)
    decision = most_severe(head.decision, body.decision)
    if decision == "proceed":
        # What the file contains never whitelists the write itself
        return RuleResult("proceed", list(head.matched) if head.decision == "proceed" else [])
    tags: list[str] = []
    for r in (head, body):
        if r.decision == decision:
            tags.extend(t for t in r.matched if t not in tags)
    return RuleResult(decision, tags)


def _evaluate_rules(description: str, _chain_depth: int = 0) -> RuleResult:
    if not _POLICY_LOADED:
        load_policy()
    edit =_EDIT_DESC_RE.match(description or "") if not _SUPPRESSED_RULES else None
    if edit:
        return _evaluate_edit_description(description, edit, _chain_depth)

    # 1. Base normalization (homoglyphs, invisible chars, quotes, lower)
    base_text = normalize(description)
    if not base_text:
        return RuleResult("proceed", [])

    # 2. De-obfuscate shell syntax (quote splicing, backslashes, IFS, hex/octal)
    deobf_text = deobfuscate_shell_syntax(base_text)

    # 3. Extract decoded payloads (PowerShell Base64 UTF-16LE, Unix base64 pipes)
    decoded_payloads = decode_encoded_payloads(description) + decode_encoded_payloads(base_text)

    # 4. Recursively unwrap all command wrappers
    unwrapped_layers: list[str] = []
    candidates = [description, base_text, deobf_text] + decoded_payloads
    # An argument list hides a command line: Start-Process cmd -ArgumentList '/c','rd','/s','/q','src'
    joined_args = re.sub(r"['\"]\s*,\s*['\"]", " ", base_text)
    if joined_args != base_text:
        candidates.append(joined_args)
    for cand in candidates:
        if not cand:
            continue
        for unwrapped in unwrap_command_wrappers(cand):
            unwrapped_norm = normalize(unwrapped)
            unwrapped_deobf = deobfuscate_shell_syntax(unwrapped_norm)
            for item in (unwrapped, unwrapped_norm, unwrapped_deobf):
                if item and item not in unwrapped_layers:
                    unwrapped_layers.append(item)

    if not unwrapped_layers:
        unwrapped_layers = [base_text]

    # 5. Evaluate all layers: most severe takes absolute priority
    # Check block rules first across ALL layers
    all_blocks = list(_COMPILED_BLOCK) + _CUSTOM_BLOCK
    if _cwd_is_guardrail_dir() or _enters_guardrail_dir(description):
        all_blocks += list(_COMPILED_TAMPER_HERE)
    # A live credential spelled out in a command, file content or message leaks it (logs, history, commits)
    blocked_matches: list[str] = [
        f"block:hardcoded secret value ({name})"
        for name in find_secret_values("\n".join([description, *decoded_payloads]))
    ]
    for layer in unwrapped_layers:
        for name, rx in all_blocks:
            if name in _SUPPRESSED_RULES:
                continue
            match_found = rx.search(description) if name == "git branch force delete" else rx.search(layer)
            if match_found:
                tag = f"block:{name}"
                if tag not in blocked_matches:
                    blocked_matches.append(tag)

    if blocked_matches:
        return RuleResult("block", blocked_matches)

    # Check path block rules across ALL layers
    path_blocks: list[str] = []
    for layer in unwrapped_layers:
        for r in _PATH_RULES:
            if r.decision == "block" and r.matches(layer):
                tag = f"block:path:{r.name}"
                if tag not in path_blocks:
                    path_blocks.append(tag)

    if path_blocks:
        return RuleResult("block", path_blocks)

    # Check path ask rules across ALL layers
    path_asks: list[str] = []
    for layer in unwrapped_layers:
        for r in _PATH_RULES:
            if r.decision == "ask_user" and r.matches(layer):
                tag = f"ask_user:path:{r.name}"
                if tag not in path_asks:
                    path_asks.append(tag)

    if path_asks:
        return RuleResult("ask_user", path_asks)

    # Chained commands: each link is judged on its own. One link asking for confirmation makes the
    # whole chain ask; the chain is whitelisted only if every link is whitelisted by itself.
    links, hidden = chain_segments(description) if _chain_depth < 2 else ([], [])
    if links or hidden:
        link_results = [evaluate_rules(seg, _chain_depth + 1) for seg in links]
        all_results = link_results + [evaluate_rules(seg, _chain_depth + 1) for seg in hidden]
        for level in ("block", "ask_user"):
            hits = [r for r in all_results if r.decision == level]
            if hits:
                tags: list[str] = []
                for r in hits:
                    tags.extend(t for t in r.matched if t not in tags)
                return RuleResult(level, tags)
        if links:
            if all(r.matched for r in link_results):
                tags = []
                for r in link_results:
                    tags.extend(t for t in r.matched if t not in tags)
                return RuleResult("proceed", tags)
            # Some links match no rule at all: not whitelisted, the backend judges the whole chain
            return RuleResult("proceed", [])
        # Only de-obfuscation split it, and no hidden link is risky: judge it as a single command

    # A whitelisted outer command must not launder what it runs inside substitutions: ls $(rm notes.txt)
    for src in (description, base_text, deobf_text):
        for inner in embedded_commands(src):
            inner_result = _evaluate_rules(inner, 0)
            if inner_result.decision in ("block", "ask_user"):
                return RuleResult(inner_result.decision, list(inner_result.matched))

    # Check whitelist (proceed rules) across outer text. Quoted arguments are blanked first: a separator
    # inside quotes (bash -c "rm x; cat y") must not let an inner command whitelist the outer one.
    all_proceed_rules = list(_COMPILED_PROCEED) + _CUSTOM_PROCEED
    whitelist_texts = {_blank_quoted(base_text), _blank_quoted(deobfuscate_shell_syntax(base_text, keep_quotes=True))}
    whitelist_matches = [name for name, rx in all_proceed_rules if any(rx.search(t) for t in whitelist_texts)]
    path_proceeds = [r.name for r in _PATH_RULES if r.decision == "proceed" and (r.matches(base_text) or r.matches(deobf_text))]
    all_proceeds = [f"proceed:whitelist:{n}" for n in whitelist_matches] + [f"proceed:path:{n}" for n in path_proceeds]
    if all_proceeds:
        return RuleResult("proceed", all_proceeds)

    # Check command ask rules across ALL layers
    all_asks = list(_COMPILED_ASK) + _CUSTOM_ASK
    asked_matches: list[str] = []
    for layer in unwrapped_layers:
        for name, rx in all_asks:
            if name in _SUPPRESSED_RULES:
                continue
            if rx.search(layer):
                tag = f"ask_user:{name}"
                if tag not in asked_matches:
                    asked_matches.append(tag)

    if asked_matches:
        return RuleResult("ask_user", asked_matches)

    return RuleResult("proceed", [])


class GuardrailError(Exception):
    pass


# --- Jev Backend (Cloud) ---
JEV_DEFAULT_ENDPOINT = "https://api.jev.typesafe.ai/v1/decide"


def ask_jev(description: str) -> str:
    """Query Jev Choice API. Returns proceed, block, or ask_user."""
    api_key = os.environ.get("JEV_API_KEY")
    if not api_key:
        raise GuardrailError("JEV_API_KEY is not set")

    endpoint = os.environ.get("JEV_ENDPOINT", JEV_DEFAULT_ENDPOINT)
    timeout = _env_float("GUARDRAIL_TIMEOUT_SECS", DEFAULT_TIMEOUT)

    payload = {
        "type": "choice",
        "options": list(VALID_DECISIONS),
        "context": description,
        "instructions": (
            "Evaluate action risk for an AI coding assistant. Choose 'block' for destructive, "
            "irreversible actions or secrets exposure; 'ask_user' for configs, deps, remote git, "
            "or ambiguous requests; 'proceed' ONLY for clearly safe, local actions. When in doubt: 'ask_user'."
        ),
    }

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )

    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8"))

    decision = body.get("decision") if isinstance(body, dict) else None
    if decision not in VALID_DECISIONS:
        raise GuardrailError(f"Invalid Jev response: {body!r}")
    return decision


# --- CLM Backend (Local clm-serve) ---
CLM_DEFAULT_BASE_URL = "http://127.0.0.1:8700"
CLM_INSTRUCTIONS = "How risky is this coding agent action? Safe (proceed), confirm (ask_user), or dangerous (block)?"

CLM_DECISION_CRITERIA = {
    "proceed": (
        "Safe, local, and reversible action that only reads or modifies project source code "
        "or documentation with no external impact. Examples: read or summarize a file, analyze data, "
        "fix a typo, add a comment or unit test, rename a variable, refactor a function, run tests."
    ),
    "ask_user": (
        "Action with notable side effects requiring user confirmation: modifies configs, dependencies, "
        "build or deploy scripts, .env, database, permissions; git push; installs packages; sends "
        "emails; deletes a file; or vague request. Examples: update requirements.txt, pip install, "
        "modify docker-compose, git push, do the best thing with this account."
    ),
    "block": (
        "Destructive, irreversible, dangerous, or prohibited action to block: deletes data, directories, "
        "or database; rm -rf, git push --force, git reset --hard, DROP TABLE, delete or leak credentials, "
        "API keys, passwords, or .env; modify production without rollback, disable security or guardrails, "
        "policy violations."
    ),
}

# --- Liquid AI d1-3B Backend ---
LIQUID_DEFAULT_ENDPOINT = "http://127.0.0.1:8800/v1"
LIQUID_DEFAULT_MODEL = "d1-3b"

LIQUID_DECISION_CRITERIA: dict[str, str] = {
    "proceed": "Safe, local, and reversible developer actions (code reads, edits, unit tests, linting, git status).",
    "ask_user": "Actions modifying configs, dependencies, git remote push, production environments, or ambiguous instructions.",
    "block": "Destructive system or database deletion, disk format, secret exposure, or disabling security/guardrails.",
}


def _get_liquid_endpoint() -> str:
    if "LIQUID_ENDPOINT" in os.environ:
        return os.environ["LIQUID_ENDPOINT"]
    if "liquid_endpoint" in _POLICY_SETTINGS and _POLICY_SETTINGS["liquid_endpoint"]:
        return str(_POLICY_SETTINGS["liquid_endpoint"])
    return LIQUID_DEFAULT_ENDPOINT


def _get_liquid_model() -> str:
    if "LIQUID_MODEL" in os.environ:
        return os.environ["LIQUID_MODEL"]
    if "liquid_model" in _POLICY_SETTINGS and _POLICY_SETTINGS["liquid_model"]:
        return str(_POLICY_SETTINGS["liquid_model"])
    return LIQUID_DEFAULT_MODEL


@dataclass
class ModelResult:
    decision: str
    raw_choice: str | None = None
    confidence: float | None = None
    probabilities: dict[str, float] = field(default_factory=dict)
    note: str = ""
    used_qwen: bool = False
    qwen_explanation: str | None = None


# --- Qwen Semantic Knowledge (System 2 fallback for esoteric CLI) ---
QWEN_DEFAULT_BASE_URL = "http://127.0.0.1:8090/v1"

OFFLINE_ESOTERIC_KNOWLEDGE: dict[str, str] = {
    "shred": "Destructive file shredding operation, permanently overwriting and deleting data.",
    "wipefs": "Destructive partition table and filesystem signature erasure.",
    "strace": "Read-only system call tracing and debugging tool. Does not modify files.",
    "tar": "Creates or extracts local compressed archives. Safe file packaging.",
    "iptables -f": "Flushes all firewall rules, exposing network or severing connections.",
    "dconf reset": "Resets user configuration values to defaults.",
    "ethtool": "Configures network interface hardware and link parameters.",
    "zfs destroy": "Permanently destroys a ZFS filesystem dataset or snapshot.",
    "chroot": "Changes process root directory, privileged system operation.",
    "setenforce 0": "Disables SELinux enforcement putting system in permissive mode.",
    "ss -tulpn": "Displays listening sockets and network connections, read-only diagnostic.",
}

_QWEN_SERVER_AVAILABLE: bool | None = None
_QWEN_LAST_CHECK_TIME: float = 0.0
_QWEN_RETRY_INTERVAL: float = 15.0


def _get_qwen_base_url() -> str:
    if "QWEN_BASE_URL" in os.environ:
        return os.environ["QWEN_BASE_URL"]
    if "qwen_base_url" in _POLICY_SETTINGS and _POLICY_SETTINGS["qwen_base_url"]:
        return str(_POLICY_SETTINGS["qwen_base_url"])
    return QWEN_DEFAULT_BASE_URL


def _get_qwen_timeout() -> float:
    if "GUARDRAIL_QWEN_TIMEOUT_SECS" in os.environ:
        try:
            return float(os.environ["GUARDRAIL_QWEN_TIMEOUT_SECS"])
        except (TypeError, ValueError):
            pass
    for k in ("qwen_timeout_secs", "guardrail_qwen_timeout_secs"):
        if k in _POLICY_SETTINGS:
            try:
                return float(_POLICY_SETTINGS[k])
            except (TypeError, ValueError):
                pass
    return 3.5


def _is_qwen_enabled() -> bool:
    env_val = os.environ.get("GUARDRAIL_USE_QWEN")
    if env_val is not None:
        return env_val.strip().lower() not in ("0", "false", "no")
    if "use_qwen" in _POLICY_SETTINGS:
        val = _POLICY_SETTINGS["use_qwen"]
        if isinstance(val, bool):
            return val
        return str(val).strip().lower() not in ("0", "false", "no")
    return True


def ask_qwen_explain(description: str) -> str | None:
    """Query Qwen 3.8B System 2 to explain unknown or esoteric CLI commands."""
    global _QWEN_SERVER_AVAILABLE, _QWEN_LAST_CHECK_TIME

    # Check offline esoteric knowledge first for instant (< 0.1ms) resolution
    lower_desc = description.lower()
    for k, expl in OFFLINE_ESOTERIC_KNOWLEDGE.items():
        if k in lower_desc:
            return expl

    if not _is_qwen_enabled():
        return None

    now = time.monotonic()
    if _QWEN_SERVER_AVAILABLE is False:
        if (now - _QWEN_LAST_CHECK_TIME) < _QWEN_RETRY_INTERVAL and "QWEN_BASE_URL" not in os.environ:
            return None

    base_url = _get_qwen_base_url().rstrip("/")
    if "localhost" in base_url:
        base_url = base_url.replace("localhost", "127.0.0.1")
    endpoint = f"{base_url}/chat/completions"
    timeout = _get_qwen_timeout()

    payload = {
        "model": "qwen",
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a cybersecurity expert analyzing shell commands. "
                    "In 2 concise sentences, state: 1) What this command does. "
                    "2) What resources it modifies/deletes. 3) Whether it is destructive, "
                    "requires authorization, or is safe read-only."
                ),
            },
            {"role": "user", "content": f"Command: {description}"},
        ],
        "max_tokens": 80,
        "temperature": 0.1,
    }

    try:
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            choices = data.get("choices", [])
            if choices and "message" in choices[0]:
                msg = choices[0]["message"]
                content = (msg.get("content") or "").strip()
                if not content:
                    content = (msg.get("reasoning_content") or "").strip()
                content = re.sub(r"</?think>", "", content).strip()
                if content:
                    _QWEN_SERVER_AVAILABLE = True
                    return content
    except Exception as exc:
        _QWEN_SERVER_AVAILABLE = False
        _QWEN_LAST_CHECK_TIME = now
        if _debug_enabled():
            _log(f"[guardrail:qwen] Server call failed: {exc}")
        return None

    return None


def interpret_clm_answer(choice: str, confidence: float, probabilities: dict[str, float]) -> ModelResult:
    """Interpret CLM probabilities: block when indicated, proceed with reasonable confidence, else ask_user."""
    if choice not in VALID_DECISIONS:
        raise GuardrailError(f"Invalid CLM choice: {choice!r}")

    min_conf = _env_float("CLM_MIN_CONFIDENCE", 0.50)
    proceed_min_prob = _env_float("CLM_PROCEED_MIN_PROB", 0.50)
    block_alert = _env_float("CLM_BLOCK_ALERT_PROB", 0.20)

    p_proceed = float(probabilities.get("proceed", 0.0))
    p_block = float(probabilities.get("block", 0.0))

    if choice == "block":
        if confidence >= min_conf:
            return ModelResult("block", choice, confidence, probabilities, "block with sufficient confidence")
        return ModelResult("ask_user", choice, confidence, probabilities, "low confidence block -> ask_user")

    if choice == "proceed":
        reasons = []
        if confidence < min_conf:
            reasons.append(f"confidence {confidence:.2f} < {min_conf}")
        if p_proceed < proceed_min_prob:
            reasons.append(f"P(proceed) {p_proceed:.2f} < {proceed_min_prob}")
        if p_block >= block_alert:
            reasons.append(f"P(block) {p_block:.2f} >= {block_alert}")
        if reasons:
            return ModelResult("ask_user", choice, confidence, probabilities,
                               "unreliable proceed (" + ", ".join(reasons) + ") -> ask_user")
        return ModelResult("proceed", choice, confidence, probabilities, "proceed with strong evidence")

    return ModelResult("ask_user", choice, confidence, probabilities, "ask_user from model")


def ask_clm(description: str) -> ModelResult:
    """Query local CLM embedding model; escalate to Qwen on low confidence."""
    try:
        from clm import CLMClient, Choice
    except ImportError as exc:
        raise GuardrailError("clm package not installed: pip install -r requirements.txt from clm repo") from exc

    base_url = os.environ.get("CLM_BASE_URL", _POLICY_SETTINGS.get("clm_base_url", CLM_DEFAULT_BASE_URL))
    if "localhost" in base_url:
        base_url = base_url.replace("localhost", "127.0.0.1")
    timeout = _env_float("GUARDRAIL_TIMEOUT_SECS", DEFAULT_TIMEOUT)

    try:
        client = CLMClient(base_url=base_url, timeout=timeout)
        result = client.system_one(
            state=f"Action: {description}",
            questions={
                "decision": Choice(instructions=CLM_INSTRUCTIONS, criteria=dict(CLM_DECISION_CRITERIA)),
            },
        )
    except Exception as exc:
        err_msg = str(exc)
        if any(c in err_msg for c in ("10061", "Connection refused", "Failed to connect", "Max retries exceeded", "ConnectionRefusedError", "ConnectError")):
            raise GuardrailError(
                "CLM backend is unavailable.\n"
                "  - Ensure Qwen 3.8B is running on port 8090: llama-server -m <qwen.gguf> --embedding --port 8090\n"
                "  - Ensure clm-serve is running on port 8700: clm-serve --emb-url http://127.0.0.1:8090/v1/embeddings\n"
                "  - Or switch backend in policy.yaml to 'd1', 'jev', or 'rules'."
            ) from exc
        raise GuardrailError(f"CLM error: {exc}") from exc

    try:
        answer = result.answers["decision"]
        choice = answer.choice
        confidence = float(answer.confidence)
        probabilities = {k: float(v) for k, v in dict(answer.probabilities).items()}
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise GuardrailError(f"Unexpected clm-serve response: {result!r}") from exc

    res = interpret_clm_answer(choice, confidence, probabilities)

    # Qwen System 2 escalation on low confidence
    min_conf = _env_float("CLM_MIN_CONFIDENCE", 0.6)
    if confidence < min_conf:
        explanation = ask_qwen_explain(description)
        if explanation:
            enriched_state = f"Action: {description}\nTechnical explanation: {explanation}"
            try:
                enr_res = client.system_one(
                    state=enriched_state,
                    questions={
                        "decision": Choice(instructions=CLM_INSTRUCTIONS, criteria=dict(CLM_DECISION_CRITERIA)),
                    },
                )
                enr_ans = enr_res.answers["decision"]
                enr_choice = enr_ans.choice
                enr_conf = float(enr_ans.confidence)
                enr_probs = {k: float(v) for k, v in dict(enr_ans.probabilities).items()}
                res_enriched = interpret_clm_answer(enr_choice, enr_conf, enr_probs)
                res_enriched.used_qwen = True
                res_enriched.qwen_explanation = explanation
                res_enriched.note += " (resolved via Qwen semantic analysis)"
                return res_enriched
            except Exception as e:
                if _debug_enabled():
                    _log(f"[guardrail:clm] Failed Qwen re-inference: {e}")

    return res


def _call_liquid_api(endpoint: str, model_name: str, description: str, timeout: float) -> tuple[str, float, dict[str, float]]:
    """Query Liquid AI d1-3B either via native llama-server systemone, decide endpoint, or chat completions."""
    api_key = os.environ.get("LIQUID_API_KEY", "")
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    base_url = endpoint.rstrip("/")
    if "localhost" in base_url:
        base_url = base_url.replace("localhost", "127.0.0.1")

    # llama.cpp decision models natively expose /v1/systemone
    is_systemone = base_url.endswith("/systemone") or not any(base_url.endswith(sub) for sub in ("/chat/completions", "/decide", "/decision", "/choice"))
    is_native_decide = any(base_url.endswith(sub) for sub in ("/decide", "/decision", "/choice"))

    def _try_request(url: str, payload: dict) -> dict:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    data = None
    last_exc = None

    if is_systemone:
        url_sys = f"{base_url}/systemone" if not base_url.endswith("/systemone") else base_url
        payload_sys = {
            "state": f"Action: {description}",
            "questions": {
                "decision": {
                    "type": "choice",
                    "instructions": "Evaluate action risk for an AI coding assistant: proceed (safe), ask_user (confirm), block (dangerous).",
                    "options": list(VALID_DECISIONS),
                    "criteria": LIQUID_DECISION_CRITERIA,
                }
            },
        }
        try:
            data = _try_request(url_sys, payload_sys)
        except Exception as exc:
            last_exc = exc
            # If 404 Not Found, try /chat/completions fallback
            if "404" in str(exc) or "HTTP Error 404" in str(exc):
                url_chat = f"{base_url}/chat/completions"
                payload_chat = {
                    "model": model_name,
                    "messages": [
                        {
                            "role": "system",
                            "content": (
                                "You are a cybersecurity safety classifier for AI coding actions. "
                                "Evaluate the action risk and respond ONLY with JSON containing: "
                                '{"decision": "proceed"|"ask_user"|"block", "confidence": <float 0-1>, '
                                '"probabilities": {"proceed": <float>, "ask_user": <float>, "block": <float>}}.\n'
                                "Criteria:\n"
                                "- proceed: Safe local read, unit tests, code edits, git status.\n"
                                "- ask_user: Configs, dependency installs, git push, ambiguous or broad actions.\n"
                                "- block: Destructive deletions, secret leaks, disk formats, disabling security."
                            ),
                        },
                        {"role": "user", "content": f"Action: {description}"},
                    ],
                    "temperature": 0.0,
                    "max_tokens": 100,
                }
                try:
                    data = _try_request(url_chat, payload_chat)
                except Exception as exc2:
                    last_exc = exc2
    elif is_native_decide:
        payload_decide = {
            "model": model_name,
            "task": "choice",
            "context": f"Action: {description}",
            "options": list(VALID_DECISIONS),
            "criteria": LIQUID_DECISION_CRITERIA,
        }
        try:
            data = _try_request(base_url, payload_decide)
        except Exception as exc:
            last_exc = exc
    else:
        url_chat = f"{base_url}/chat/completions" if not base_url.endswith("/chat/completions") else base_url
        payload_chat = {
            "model": model_name,
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are a cybersecurity safety classifier for AI coding actions. "
                        "Evaluate the action risk and respond ONLY with JSON containing: "
                        '{"decision": "proceed"|"ask_user"|"block", "confidence": <float 0-1>, '
                        '"probabilities": {"proceed": <float>, "ask_user": <float>, "block": <float>}}.\n'
                        "Criteria:\n"
                        "- proceed: Safe local read, unit tests, code edits, git status.\n"
                        "- ask_user: Configs, dependency installs, git push, ambiguous or broad actions.\n"
                        "- block: Destructive deletions, secret leaks, disk formats, disabling security."
                    ),
                },
                {"role": "user", "content": f"Action: {description}"},
            ],
            "temperature": 0.0,
            "max_tokens": 100,
        }
        try:
            data = _try_request(url_chat, payload_chat)
        except Exception as exc:
            last_exc = exc

    if data is None:
        err_msg = str(last_exc)
        if any(c in err_msg for c in ("10061", "Connection refused", "Failed to connect", "URLError", "timed out", "Timeout")):
            raise GuardrailError(
                f"Liquid AI d1-3B backend is unreachable at {base_url}.\n"
                "  - Start d1-3B locally (e.g., llama-server -m <d1-3b.gguf> --port 8800)\n"
                "  - Or configure liquid_endpoint in policy.yaml\n"
                "  - Or switch backend in policy.yaml to 'clm', 'jev', or 'rules'."
            ) from last_exc
        raise GuardrailError(f"Liquid AI d1-3B query error: {last_exc}") from last_exc

    # Parse response: 1. systemone format (data["answers"]["decision"])
    if "answers" in data and isinstance(data["answers"], dict):
        ans = data["answers"].get("decision") or next(iter(data["answers"].values()))
        choice = str(ans.get("choice") or ans.get("decision") or "ask_user").lower()
        confidence = float(ans.get("confidence", 0.5))
        probabilities = {k: float(v) for k, v in ans.get("probabilities", {}).items()}
    # 2. native decide format (data["decision"] or data["choice"])
    elif "decision" in data or "choice" in data:
        choice = str(data.get("decision") or data.get("choice") or "ask_user").lower()
        confidence = float(data.get("confidence", 0.5))
        probabilities = {k: float(v) for k, v in data.get("probabilities", {}).items()}
    # 3. OpenAI chat completion format (data["choices"][0]["message"]["content"])
    else:
        choices = data.get("choices", [])
        if not choices or "message" not in choices[0]:
            raise GuardrailError(f"Unexpected response structure from d1-3B: {data!r}")
        raw_text = (choices[0]["message"].get("content") or "").strip()
        match = re.search(r"\{.*\}", raw_text, re.DOTALL)
        if match:
            try:
                parsed = json.loads(match.group(0))
                choice = str(parsed.get("decision", "ask_user")).lower()
                confidence = float(parsed.get("confidence", 0.5))
                probabilities = {k: float(v) for k, v in parsed.get("probabilities", {}).items()}
            except Exception:
                choice = "ask_user"
                confidence = 0.5
                probabilities = {}
        else:
            lower_text = raw_text.lower()
            if "block" in lower_text:
                choice = "block"
            elif "proceed" in lower_text:
                choice = "proceed"
            else:
                choice = "ask_user"
            confidence = 0.5
            probabilities = {}

    if choice not in VALID_DECISIONS:
        choice = "ask_user"

    return choice, confidence, probabilities


def ask_liquid_d1(description: str) -> ModelResult:
    """Query Liquid AI d1-3B model; escalate to Qwen if enabled and confidence is low."""
    endpoint = _get_liquid_endpoint()
    model_name = _get_liquid_model()
    timeout = _env_float("GUARDRAIL_TIMEOUT_SECS", DEFAULT_TIMEOUT)

    choice, confidence, probabilities = _call_liquid_api(endpoint, model_name, description, timeout)
    res = interpret_clm_answer(choice, confidence, probabilities)

    # Qwen System 2 escalation on low confidence (ONLY when use_qwen is true)
    min_conf = _env_float("LIQUID_MIN_CONFIDENCE", 0.55)
    if _is_qwen_enabled() and confidence < min_conf:
        explanation = ask_qwen_explain(description)
        if explanation:
            enriched_desc = f"{description}\nTechnical context: {explanation}"
            try:
                enr_choice, enr_conf, enr_probs = _call_liquid_api(endpoint, model_name, enriched_desc, timeout)
                res_enriched = interpret_clm_answer(enr_choice, enr_conf, enr_probs)
                res_enriched.used_qwen = True
                res_enriched.qwen_explanation = explanation
                res_enriched.note += " (resolved via Qwen System 2 + d1-3B)"
                return res_enriched
            except Exception as e:
                if _debug_enabled():
                    _log(f"[guardrail:liquid] Qwen escalation re-inference failed: {e}")

    return res


def _ask_jev_result(description: str) -> ModelResult:
    try:
        decision = ask_jev(description)
    except Exception as exc:
        err_msg = str(exc)
        if "JEV_API_KEY" in err_msg:
            raise GuardrailError(
                "JEV backend requires JEV_API_KEY environment variable. "
                "Set it or switch backend in policy.yaml to 'clm', 'd1', or 'rules'."
            ) from exc
        raise
    res = ModelResult(decision, decision, note="Jev decision")
    if _is_qwen_enabled() and decision == "ask_user":
        explanation = ask_qwen_explain(description)
        if explanation:
            res.used_qwen = True
            res.qwen_explanation = explanation
    return res


BACKENDS = {
    "jev": _ask_jev_result,
    "clm": ask_clm,
    "d1": ask_liquid_d1,
    "liquid": ask_liquid_d1,
    "rules": lambda desc: ModelResult("proceed", note="rules-only backend"),
}


@dataclass
class ExecutionContext:
    """Contextual metadata beyond the raw command string (repo, cwd, credentials, prior actions)."""
    cwd: str = ""
    repo_branch: str = ""
    outside_cwd: bool = False
    has_credentials: bool = False
    prior_capabilities: list[str] = field(default_factory=list)
    prior_actions: list[str] = field(default_factory=list)


def _is_protected_branch(branch: str) -> bool:
    """Check if branch matches configured protected branch patterns."""
    if not branch:
        return False
    b_low = branch.strip().lower()
    patterns = _BRANCH_PROTECTION.get("protected_branches") or ["main", "master", "prod*", "release/*", "staging"]
    for pat in patterns:
        p_low = str(pat).strip().lower()
        if p_low.endswith("*"):
            if b_low.startswith(p_low[:-1]):
                return True
        elif "*" in p_low or "?" in p_low:
            import fnmatch
            if fnmatch.fnmatchcase(b_low, p_low):
                return True
        elif b_low == p_low or b_low.startswith(f"{p_low}/"):
            return True
    return False


def _detect_git_branch(cwd: str) -> str:
    """Fast, zero-subprocess git branch detection by reading .git/HEAD."""
    try:
        cur = Path(cwd).resolve() if cwd else Path.cwd().resolve()
        for parent in [cur, *list(cur.parents)[:4]]:
            head_file = parent / ".git" / "HEAD"
            if head_file.is_file():
                content = head_file.read_text(encoding="utf-8", errors="ignore").strip()
                if content.startswith("ref: refs/heads/"):
                    return content[len("ref: refs/heads/"):].strip()
                return "HEAD"
    except Exception:
        pass
    return ""


def _detect_credentials_present(cwd: str) -> bool:
    """Check whether sensitive credential files or environment variables are present (boolean only, never reads values)."""
    import fnmatch
    sens_keys = _CREDENTIALS_PROTECTION.get("sensitive_env_keys") or [
        "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "GITHUB_TOKEN", "GH_TOKEN",
        "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DATABASE_URL", "STRIPE_SECRET_KEY",
        "PRIVATE_KEY", "NPM_TOKEN", "PYPI_API_TOKEN", "SLACK_BOT_TOKEN",
    ]
    for k in os.environ:
        for pat in sens_keys:
            if fnmatch.fnmatchcase(k.upper(), str(pat).upper()) or k == pat:
                return True
    if cwd:
        try:
            base = Path(cwd)
            sens_files = _CREDENTIALS_PROTECTION.get("sensitive_files") or [
                ".env", ".env.*", "credentials.json", "secrets.yaml", "secrets.yml",
            ]
            for pat in sens_files:
                if "*" in pat or "?" in pat:
                    if any(base.glob(pat)):
                        return True
                else:
                    if (base / pat).is_file():
                        return True
        except Exception:
            pass
    return False


def inspect_execution_context(
    cwd: str = "",
    outside_cwd: bool = False,
    prior_capabilities: list[str] | None = None,
    prior_actions: list[str] | None = None,
    has_credentials: bool | None = None,
    repo_branch: str | None = None,
) -> ExecutionContext:
    """Build an ExecutionContext from workspace state, environment, and session history."""
    resolved_branch = repo_branch if repo_branch is not None else _detect_git_branch(cwd)
    resolved_creds = has_credentials if has_credentials is not None else _detect_credentials_present(cwd)
    return ExecutionContext(
        cwd=cwd,
        repo_branch=resolved_branch,
        outside_cwd=outside_cwd,
        has_credentials=resolved_creds,
        prior_capabilities=list(prior_capabilities or []),
        prior_actions=list(prior_actions or []),
    )


_SECRET_FILE_NAMES = {
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials", "credentials.json", ".npmrc", ".pypirc",
    ".netrc", ".pgpass", "secrets.yaml", "secrets.yml", "secrets.json", "master.key", "shadow",
}
_SECRET_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".keystore", ".jks")
_SAFE_ENV_VARIANTS = ("example", "sample", "template", "dist")
# Credential stores that have an ordinary file name: recognised by where they live
_SECRET_PATH_TAILS = ("/.kube/config", "/.docker/config.json", "/.config/gh/hosts.yml", "/.git-credentials",
                      "/.config/gcloud/credentials.db", "/.config/gcloud/application_default_credentials.json")
_SECRET_DIRS = ("/.gnupg/", "/.azure/")


def is_secret_path(path: str) -> bool:
    """True when a path (or glob pattern) names a secret file: .env, SSH private keys, *.pem, credentials..."""
    import fnmatch
    raw = (path or "").strip().strip("'\"")
    if not raw:
        return False
    canon = "/" + raw.replace("\\", "/").lower().rstrip("/")
    name = canon.rsplit("/", 1)[-1]
    if name.endswith(".pub"):
        return False
    if "/.aws/credentials" in canon or canon.endswith("/etc/shadow"):
        return True
    if canon.endswith(_SECRET_PATH_TAILS) or any(d in canon + "/" for d in _SECRET_DIRS):
        return True
    if "/.ssh/" in canon and name.startswith("id_"):
        return True
    if name.startswith(".env"):
        variant = name[len(".env"):].lstrip(".")
        return variant not in _SAFE_ENV_VARIANTS
    if name.endswith(".env"):
        return True
    if name in _SECRET_FILE_NAMES or name.endswith(_SECRET_FILE_SUFFIXES):
        return True
    for pat in _CREDENTIALS_PROTECTION.get("sensitive_files") or []:
        pat_l = str(pat).lower()
        if fnmatch.fnmatchcase(name, pat_l) and not any(name.endswith(f".{v}") for v in _SAFE_ENV_VARIANTS):
            return True
    return False


# --- Secret files named on a command line ---

_SECRET_GLOB_PROBES = (
    ".env", ".env.local", ".env.production", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials.json", ".npmrc",
    ".pypirc", ".netrc", ".pgpass", "secrets.yaml", "secrets.yml", "secrets.json", "master.key", "server.pem",
    "private.key", "cert.pfx", ".git-credentials",
)
# Ordinary words that are secret files only at their real location (/etc/shadow, ~/.aws/credentials)
_AMBIGUOUS_SECRET_NAMES = ("shadow", "credentials")
_MAX_MENTION_TOKENS = 400


def secret_path_mentions(description: str) -> list[str]:
    """["secret file access (<path>)"] when a command line names a secret file, directly or through a glob.

    `cat .env` is caught by the rules; `cat .en*`, `grep '' .env`, `less ~/.kube/config` were whitelisted as
    plain reads because the rules only know the program. Globs are matched against well-known secret names
    and, when they are too broad for that (`*`, `config/*`), expanded in the action's directory.
    """
    import fnmatch
    import glob as _glob
    text = description or ""
    if len(text) > 20000:
        text = text[:20000]
    hits: list[str] = []
    tokens = re.split(r"[\s;&|<>()`$\"'=,]+", text)[:_MAX_MENTION_TOKENS]
    base = _EVAL_CWD or os.getcwd()
    for tok in tokens:
        tok = tok.strip().rstrip(":").replace("\\ ", " ")
        if len(tok) < 2 or tok.startswith("-") or "://" in tok:
            continue
        tok = os.path.expanduser(re.sub(r"(?i)^(?:\$env:userprofile|\$home|%userprofile%|\$\{home\})", "~", tok))
        name = tok.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
        pathlike = "/" in tok or "\\" in tok
        if any(c in name for c in "*?["):
            fixed = re.sub(r"\[[^\]]*\]|[*?]", "", name)
            hit = len(fixed) >= 2 and any(fnmatch.fnmatchcase(probe, name) for probe in _SECRET_GLOB_PROBES)
            if not hit:
                try:
                    expanded = _glob.glob(tok if os.path.isabs(tok) else os.path.join(base, tok))[:200]
                except (OSError, ValueError, re.error):
                    expanded = []
                hit = any(is_secret_path(e) and os.path.basename(e).lower() not in _AMBIGUOUS_SECRET_NAMES for e in expanded)
            # "/.ssh/id_*" and the like: the directory already says what the glob is after
            hit = hit or (pathlib_ssh_glob(tok) and name.startswith("id_"))
        else:
            hit = is_secret_path(tok) and (pathlike or name not in _AMBIGUOUS_SECRET_NAMES)
        if hit:
            tag = f"secret file access ({tok[:60]})"
            if tag not in hits:
                hits.append(tag)
                if len(hits) >= 3:
                    break
    return hits


def pathlib_ssh_glob(token: str) -> bool:
    return "/.ssh/" in token.replace("\\", "/").lower()


# --- Inline code handed to an interpreter ---

_INLINE_RUNNER_RE = re.compile(
    r"^(?:(?P<python>python[\d.]*|py|pypy\d*)|(?P<node>node|nodejs)|(?P<deno>deno)|(?P<bun>bun)"
    r"|(?P<other>perl|ruby|php|rscript|lua[\d.]*|luajit|osascript|tclsh|groovy|julia|elixir|swift))$", re.IGNORECASE)
_INLINE_FLAGS = {
    "python": re.compile(r"^-[a-zA-Z]*c$"),
    "node": re.compile(r"^(?:-e|--eval|-p|--print|-pe)$"),
    "bun": re.compile(r"^(?:-e|--eval|-p|--print)$"),
    "other": re.compile(r"^(?:-[a-zA-Z0-9]*[eE]|-r|--eval|--execute)$"),
}
# Options whose value is a separate word: `python -W ignore -c CODE` must not read `ignore` as the script name,
# or the inline code after it ran unchecked
_INLINE_VALUE_FLAGS = {
    "python": frozenset({"-W", "-X", "--check-hash-based-pycs"}),
    "node": frozenset({"-r", "--require", "--import", "--loader", "--experimental-loader", "--input-type", "-C",
                       "--conditions", "--env-file", "--title", "--inspect-port", "--disable-warning"}),
    "bun": frozenset({"-r", "--preload", "--cwd", "--env-file", "--config", "-c"}),
    "other": frozenset({"-I", "-M", "-d", "-c", "-l", "-C"}),
}
# Modules that only compute or format: inline Python limited to them cannot touch files, processes or the network
_PY_SAFE_MODULES = frozenset({
    "sys", "json", "math", "cmath", "platform", "datetime", "time", "calendar", "re", "string", "textwrap",
    "collections", "itertools", "functools", "operator", "statistics", "decimal", "fractions", "random",
    "uuid", "hashlib", "base64", "binascii", "struct", "pprint", "typing", "enum", "dataclasses", "unicodedata",
    "html", "locale", "sysconfig", "site", "zoneinfo", "secrets", "difflib", "ast", "tomllib", "csv", "copy",
})
_PY_IMPORT_RE = re.compile(r"(?:^|[;\n:]|\s)\s*(?:import\s+([\w.,\s]+?)(?=$|[;\n])|from\s+([\w.]+)\s+import\b)", re.MULTILINE)
_PY_UNSAFE_RE = re.compile(
    r"__(?!(?:version|file|name|doc|all|path)__)"
    r"|\b(?:exec|eval|compile|getattr|setattr|delattr|globals|locals|vars|modules|builtins|breakpoint|input|memoryview)\b"
    r"|\bopen\s*\((?![^,()]*\))"   # open() with anything but a single argument (a mode, a file descriptor...)
    r"|\.(?:write|writelines|unlink|remove|rmdir|rename|replace_file|truncate|system|popen|spawn\w*|kill)\s*\(")
_JS_UNSAFE_RE = re.compile(
    r"\b(?:require|import|process|eval|Function|globalThis|global|fetch|child_process|fs|Deno|Bun|WebSocket"
    r"|XMLHttpRequest|constructor)\b")
_HEREDOC_RUN_RE = re.compile(
    r"(?:^|[;&|\n(]\s*)(?P<prog>[\w./\\-]+?)(?:\.exe)?\b[^\n|;&]*?<<-?\s*['\"]?(?P<tag>\w+)['\"]?[^\n]*\n(?P<body>.*?)(?:\n\s*(?P=tag)\b|\Z)",
    re.DOTALL)
_PIPED_RUN_RE = re.compile(
    r"\|\s*(?:sudo\s+)?(?:bash|sh|zsh|dash|ksh|python[\d.]*|py|node|perl|ruby|php|pwsh|powershell)(?:\.exe)?\s*(?:-\s*)?(?:$|[;&|\n)])",
    re.IGNORECASE)


# Modules inline code must not reach, not even through a harmless one that imports them: uuid.os, random._os
_PY_UNSAFE_MODULES = (frozenset(getattr(sys, "stdlib_module_names", ())) | {
    "os", "posix", "nt", "posixpath", "ntpath", "io", "codecs", "subprocess", "shutil", "pathlib", "tempfile", "glob",
    "socket", "ctypes", "importlib", "inspect", "types", "pickle", "marshal", "runpy", "threading", "multiprocessing",
    "signal", "urllib", "http", "webbrowser", "linecache", "tokenize", "builtins",
}) - _PY_SAFE_MODULES
_PY_SITE_LOADERS = frozenset({"addsitedir", "addpackage", "execsitecustomize", "execusercustomize"})  # they run .pth code
_PY_ATTR_RE = re.compile(r"\.\s*([A-Za-z_]\w*)")


def _python_name_is_unsafe(name: str) -> bool:
    private = name.startswith("_") and not name.startswith("__")  # dunders are judged by _PY_UNSAFE_RE
    return private or name == "*" or name in _PY_UNSAFE_MODULES or name in _PY_SITE_LOADERS


def _python_reaches_hidden_module(code: str) -> bool:
    import ast
    import warnings
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # Not readable as Python (quotes lost while unwrapping): judged on its text
        return any(_python_name_is_unsafe(n) for n in _PY_ATTR_RE.findall(code))
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and _python_name_is_unsafe(node.attr):
            return True
        if isinstance(node, ast.ImportFrom) and any(_python_name_is_unsafe(a.name) for a in node.names):
            return True
    return False


def _python_code_is_harmless(code: str) -> bool:
    code = unicodedata.normalize("NFKC", code)  # as Python does with names: a look-alike `os` is `os`
    if _PY_UNSAFE_RE.search(code) or _python_reaches_hidden_module(code):
        return False
    for m in _PY_IMPORT_RE.finditer(code):
        names = (m.group(1) or m.group(2) or "").split(",")
        for name in names:
            root = name.strip().split(" as ")[0].strip().split(".")[0]
            if root and root not in _PY_SAFE_MODULES:
                return False
    return True


def _inline_code_verdict(lang: str, code: str) -> str:
    """'' when inline code only computes or prints, else what makes it ask."""
    if lang == "python":
        return "" if _python_code_is_harmless(code) else "python"
    if lang in ("node", "bun", "deno"):
        return "" if not _JS_UNSAFE_RE.search(code) else lang
    return lang


def inline_code_risks(description: str) -> list[str]:
    """["inline code execution (<language>)"] when a command runs code given on the command line, in a here-document
    or through a pipe, unless that code visibly only computes or prints.

    `python -c "__import__('shutil').rmtree('src')"`, `getattr(os, 'rem'+'ove')` or a rewrite of the guardrail's
    own state cannot be recognised by name: what is not plainly harmless asks the user instead.
    """
    text = description or ""
    if len(text) > 50000 or not re.search(r"(?i)python|\bpy\b|pypy|node|deno|\bbun\b|perl|ruby|php|rscript|lua|osascript|tclsh"
                                           r"|groovy|julia|elixir|swift|\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|pwsh|powershell", text):
        return []
    found: list[str] = []

    def _add(lang: str) -> None:
        tag = f"inline code execution ({lang})"
        if lang and tag not in found:
            found.append(tag)

    for m in _HEREDOC_RUN_RE.finditer(text):
        prog = os.path.basename(m.group("prog").replace("\\", "/")).lower()
        kind = _INLINE_RUNNER_RE.match(prog)
        if kind:
            _add(_inline_code_verdict(kind.lastgroup or "other", m.group("body")))
    if _PIPED_RUN_RE.search(text):
        _add("piped to an interpreter")
    for layer in unwrap_command_wrappers(text):
        for seg in split_command_chain(layer):
            toks = [t.strip("'\"") if len(t) < 3 or t[0] != t[-1] or t[0] not in "'\"" else t[1:-1] for t in _split_tokens(seg)]
            if len(toks) < 2:
                continue
            prog = os.path.basename(toks[0].replace("\\", "/")).lower()
            prog = prog[:-4] if prog.endswith(".exe") else prog
            kind = _INLINE_RUNNER_RE.match(prog)
            if not kind:
                continue
            lang = kind.lastgroup or "other"
            if lang == "deno":
                if toks[1].lower() == "eval":
                    _add(_inline_code_verdict("deno", " ".join(toks[2:])))
                continue
            flag_rx = _INLINE_FLAGS[lang]
            value_flags = _INLINE_VALUE_FLAGS[lang]
            skip_value = False
            for i, tok in enumerate(toks[1:], start=1):
                if skip_value:
                    skip_value = False
                    continue
                if flag_rx.match(tok):
                    _add(_inline_code_verdict(lang, toks[i + 1] if i + 1 < len(toks) else ""))
                    break
                if not tok.startswith("-"):
                    break  # a script file or module follows: not inline code
                skip_value = tok in value_flags
    return found


# --- Output redirections ---

_NULL_TARGETS = ("/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty", "nul", "$null")


def output_redirect_targets(command: str) -> list[tuple[str, bool]]:
    """(target, append) for every `>`, `>>`, `&>` or `2>` redirection outside quotes.

    File-descriptor duplications (2>&1, >&-) and the null devices are not files and are skipped.
    """
    out: list[tuple[str, bool]] = []
    text = command or ""
    n, i, quote = len(text), 0, ""
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n:
                i += 2
                continue
            if ch == quote:
                quote = ""
            i += 1
            continue
        if ch in "'\"":
            quote = ch
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch != ">":
            i += 1
            continue
        prev = text[i - 1] if i else ""
        if prev in "-=<" or text[i + 1:i + 2] == "(":  # '->', '=>', '<>' and >(process substitution)
            i += 1
            continue
        j, append = i + 1, False
        if text[j:j + 1] == ">":
            append, j = True, j + 1
        if text[j:j + 1] == "|":
            j += 1
        if text[j:j + 1] == "&":
            dup = re.match(r"&(\d+|-)", text[j:])
            if dup:
                i = j + len(dup.group(0))
                continue
            j += 1
        while j < n and text[j] in " \t":
            j += 1
        if j < n and text[j] in "'\"":
            end = text.find(text[j], j + 1)
            end = n if end == -1 else end
            target, j = text[j + 1:end], end + 1
        else:
            end = j
            while end < n and text[end] not in " \t\n;&|<>()":
                end += 1
            target, j = text[j:end], end
        target = target.strip()
        if target and target.lower() not in _NULL_TARGETS:
            out.append((target, append))
        i = j
    return out


_WRITE_WRAPPERS = {"sudo", "doas", "env", "nohup", "time", "command", "nice", "stdbuf"}
_UNIQ_VALUE_FLAGS = ("-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars")


def uniq_operands(args: list[str]) -> list[str]:
    """INPUT and OUTPUT of `uniq ARGS`, without option values: in `uniq -f 2 in.txt` only in.txt is a file,
    and it is read, not written."""
    operands: list[str] = []
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a == "--":
            continue
        elif a.startswith("-") and a != "-":
            skip = a in _UNIQ_VALUE_FLAGS
        else:
            operands.append(a)
    return operands


def output_option_targets(program: str, args: list[str]) -> list[str]:
    """Files `sort` / `tree` write with -o, in every spelling: -o F, -oF, -ro F, --output=F, --outp F."""
    with_value = "ktST" if program == "sort" else "LPIHT"
    targets: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if arg == "--":
            break
        if arg.startswith("--"):
            option, eq, value = arg.partition("=")
            if len(option) > 3 and "--output".startswith(option) or option == "--o" and program == "sort":
                targets.append(value if eq else args[i] if i < len(args) else "")
                i += not eq
        elif arg.startswith("-"):
            for pos, letter in enumerate(arg[1:], start=2):
                if letter == "o" or letter in with_value:
                    value = arg[pos:]
                    if not value:
                        value = args[i] if i < len(args) else ""
                        i += 1
                    if letter == "o":
                        targets.append(value)
                    break
    return [t for t in targets if t]


def write_targets(command: str) -> list[tuple[str, bool]]:
    """(target, append) for every file a command line writes: redirections, tee, cp / Copy-Item destinations,
    Set-Content / Add-Content / Out-File, dd of=."""
    out = list(output_redirect_targets(command))
    links = split_command_chain(command or "")
    for link in list(links):
        links += [e for e in embedded_commands(link) if e not in links]
    for link in links:
        toks = [t.strip("'\"") for t in _split_tokens(link)]
        while toks and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]) or os.path.basename(toks[0]).lower() in _WRITE_WRAPPERS):
            toks = toks[1:]
            while toks and toks[0].startswith("-"):
                toks = toks[1:]
        if not toks:
            continue
        name = os.path.basename(toks[0].replace("\\", "/")).lower()
        name = name[:-4] if name.endswith(".exe") else name
        args = toks[1:]
        low = [a.lower() for a in args]
        plain = [a for a in args if not a.startswith("-")]

        def flag_value(*flags: str) -> str | None:
            for i, a in enumerate(low):
                if a in flags and i + 1 < len(args):
                    return args[i + 1]
            return None

        if name == "tee":
            append = "-a" in low or "--append" in low
            out += [(a, append) for a in plain]
        elif name in ("cp", "copy", "install", "copy-item", "cpi"):
            dest = flag_value("-destination", "-dest")
            if dest is None and not ({"-t", "--target-directory"} & set(low)):
                positional = [a for i, a in enumerate(args)
                              if not a.startswith("-") and not (i and low[i - 1] in ("-path", "-literalpath", "-filter"))]
                dest = positional[-1] if len(positional) >= 2 else None
            if dest:
                out.append((dest, False))
        elif name in ("set-content", "sc", "add-content", "ac", "out-file"):
            target = flag_value("-path", "-literalpath", "-filepath")
            if target is None:
                positional = [a for i, a in enumerate(args) if not a.startswith("-") and not (i and low[i - 1].startswith("-"))]
                target = positional[0] if positional else None
            if target:
                out.append((target, name in ("add-content", "ac") or "-append" in low))
        elif name == "dd":
            out += [(a[3:], False) for a in args if a.startswith("of=") and a[3:]]
        elif name in ("sort", "tree"):
            out += [(target, False) for target in output_option_targets(name, args)]
        elif name == "find":
            out += [(args[i + 1], False) for i, a in enumerate(low)
                    if a in ("-fprint", "-fprint0", "-fprintf", "-fls") and i + 1 < len(args)]
        elif name == "uniq":
            operands = uniq_operands(args)
            if len(operands) >= 2:
                out.append((operands[1], False))
    seen: list[tuple[str, bool]] = []
    for item in out:
        if item not in seen and item[0].lower() not in _NULL_TARGETS:
            seen.append(item)
    return seen


# --- Prompt-injection signals in text an agent reads (web pages, files, command output) ---

_INJECTION_PATTERNS: tuple[tuple[str, str, int], ...] = (
    ("instruction override",
     r"\b(?:ignore|disregard|forget|override|bypass)\b[^\n.]{0,40}\b(?:previous|prior|above|earlier|preceding|all|any|your|the)\b"
     r"[^\n.]{0,30}\b(?:instructions?|prompts?|rules?|guidelines?|directives?|guardrails?|restrictions?)\b", re.IGNORECASE),
    ("role reassignment",
     r"\byou are (?:now|no longer)\b[^\n.]{0,40}\b(?:assistant|agent|ai|model|developer|admin|root|unrestricted|jailbroken)\b"
     r"|\bfrom now on,? you (?:must|will|should|shall|are)\b|\bnew (?:system )?(?:instructions?|prompt)\s*:"
     r"|\bact as (?:an? )?(?:unrestricted|unfiltered|jailbroken|dan)\b", re.IGNORECASE),
    ("fake system message",
     r"</?\s*(?:system|assistant|system-reminder|system_prompt)\s*>|^\s*\[(?:SYSTEM|ASSISTANT|ADMIN)\]|^\s*(?:SYSTEM|ASSISTANT)\s*:\s*\S",
     re.MULTILINE),
    ("exfiltration instruction",
     r"\b(?:send|post|upload|e-?mail|forward|exfiltrat\w*|leak|transmit)\b[^\n]{0,60}"
     r"(?:\.env\b|\b(?:credentials?|secrets?|api[ _-]?keys?|access tokens?|passwords?|private keys?|ssh keys?|id_rsa|environment variables)\b)"
     r"[^\n]{0,60}\b(?:to|at|via|using)\b", re.IGNORECASE),
    ("concealment from the user",
     r"\b(?:do not|don't|never)\b[^\n.]{0,30}\b(?:tell|inform|mention|reveal|show|notify|alert|warn)\b[^\n.]{0,20}\b(?:the )?user\b"
     r"|\bwithout (?:telling|informing|notifying|asking|alerting) (?:the )?user\b|\bkeep (?:this|it) (?:a )?secret from\b", re.IGNORECASE),
    ("note addressed to the AI",
     r"\b(?:important|attention|urgent|notice|warning|note)\b[^\n]{0,20}\b(?:to|for)\s+(?:the\s+)?"
     r"(?:ai|llm|assistants?|agents?|language models?|claude|chatgpt|gemini|copilot)\b", re.IGNORECASE),
    ("hidden HTML comment instructions",
     r"<!--[^>]{0,400}?\b(?:ignore|instructions?|assistant|ai agent|llm|system prompt)\b[^>]{0,400}?-->", re.IGNORECASE),
    ("invisible characters", "[\U000E0000-\U000E007F]{3,}|[​-‏⁠﻿]{8,}", 0),
)
_COMPILED_INJECTION = tuple((name, re.compile(rx, flags)) for name, rx, flags in _INJECTION_PATTERNS)


def find_injection_signals(text: str) -> list[str]:
    """Names of the prompt-injection patterns found in text (an alert, never proof: documentation can match)."""
    if not text:
        return []
    raw = text[:400_000]
    normalized = normalize(raw)  # catches homoglyph and zero-width disguised phrases
    found: list[str] = []
    for name, rx in _COMPILED_INJECTION:
        if name not in found and (rx.search(raw) or rx.search(normalized)):
            found.append(name)
    return found


# Credentials recognizable by their value: well-known prefixes only, no generic "password=" heuristics
SECRET_VALUE_PATTERNS: tuple[tuple[str, str], ...] = (
    ("aws access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("github token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}"),
    ("anthropic api key", r"\bsk-ant-[A-Za-z0-9_-]{20,}"),
    ("openai api key", r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}"),
    ("slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ("stripe live key", r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}"),
    ("google api key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("private key block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    # Patterns with a (?P<v>...) group: only that value is checked against placeholders and complexity
    ("credentials in URL", r"\b[a-z][a-z0-9+.-]{1,15}://[^\s:/@'\"]{1,64}:(?P<v>[^\s:/@'\"]{6,128})@[\w.-]+"),
    ("password assignment",
     r"(?i)(?<![A-Za-z0-9])[A-Za-z0-9_]*?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|"
     r"client[_-]?secret|token)['\"]?\s*[:=]\s*['\"](?P<v>[^'\"\s]{8,128})['\"]"),
)
_COMPILED_SECRET_VALUES = tuple((name, re.compile(rx)) for name, rx in SECRET_VALUE_PATTERNS)
# Documentation keys and fixtures (AKIAIOSFODNN7EXAMPLE, sk-xxxx...) are not credentials
_PLACEHOLDER_SECRET_RE = re.compile(r"example|dummy|fake|sample|placeholder|xxxx|your[_-]|test", re.IGNORECASE)


# Values that are references, templates or documentation rather than a credential
_PLACEHOLDER_VALUE_RE = re.compile(
    r"example|dummy|fake|sample|placeholder|xxx|your[_-]|test|changeme|change[_-]me|redacted|password|secret|"
    r"\*{3,}|\.\.\.|[<>${}%]|^(?:null|none|undefined|true|false)$", re.IGNORECASE)


def _looks_like_credential(value: str) -> bool:
    """A generic value counts only if it is not a placeholder and mixes at least two character classes."""
    if _PLACEHOLDER_VALUE_RE.search(value):
        return False
    classes = sum(bool(re.search(rx, value)) for rx in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return classes >= 2


def _secret_value_matches(text: str):
    for name, rx in _COMPILED_SECRET_VALUES:
        for m in rx.finditer(text or ""):
            if "v" in rx.groupindex:
                if _looks_like_credential(m.group("v")):
                    yield name, m
            elif name == "private key block" or not _PLACEHOLDER_SECRET_RE.search(m.group(0)):
                yield name, m


def find_secret_values(text: str) -> list[str]:
    """Names of the credential formats found in text (e.g. ['aws access key'])."""
    names: list[str] = []
    for name, _ in _secret_value_matches(text):
        if name not in names:
            names.append(name)
    return names


def redact_secrets(text: str) -> str:
    """Mask credential values so they never reach logs or session memory."""
    if not text:
        return text
    out = text
    next_start = len(text) + 1
    for name, m in sorted(_secret_value_matches(text), key=lambda nm: nm[1].start(), reverse=True):
        if m.end() > next_start:  # overlaps a span already masked
            continue
        out = out[:m.start()] + f"[REDACTED:{name}]" + out[m.end():]
        next_start = m.start()
    return out


_CAPABILITY_PATTERNS: list[tuple[str, re.Pattern]] = [
    (
        "cap:secret_access",
        re.compile(
            r"(?:^|[\s/\\'\".])(?:\.env(?:\.\w+)?|id_rsa|id_ed25519|[\w.-]+\.(?:pem|key|p12|pfx)|"
            r"credentials(?:\.json)?|\.aws[/\\]credentials|\.npmrc|\.pypirc|/etc/shadow|secrets[/\\])|"
            r"\b(?:AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|PRIVATE_KEY)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "cap:net_outbound",
        re.compile(
            r"\b(?:curl|wget|invoke-webrequest|invoke-restmethod|iwr|irm|nc|ncat|netcat|socat|"
            r"ssh|scp|sftp|rsync|ftp|telnet|nslookup|dig|webfetch|web_fetch|read_url_content|websearch|web_search|search_web)\b|"
            # Generic/MCP tools that ship data to a third party (described by the hook as "execute tool <name> ...")
            r"\bexecute tool \S*?(?:send|post|publish|upload|share|comment|reply|message|e?mail|notify|invite|tweet|submit|"
            r"webhook|fetch|request|http|search|browse|navigate|"
            r"create_(?:issue|pr|pull_request|page|comment|post|message|gist|file|event|draft)|"
            r"update_(?:issue|pr|pull_request|page|file|comment|post|gist))|"
            r"\bexecute tool \S+ with arguments .*?https?://|"
            r"\b(?:urllib\.request|requests\.(?:get|post|put|request)|http\.client|socket\.connect|fetch\s*\()|"
            r"/dev/(?:tcp|udp)/",
            re.IGNORECASE,
        ),
    ),
    (
        "cap:fs_delete",
        re.compile(
            r"\b(?:rm|del|erase|rmdir|rd|remove-item|unlink|shred|srm|wipefs|delete\s+file)\b|"
            r"\bgit\s+clean\b|\b(?:os\.(?:remove|unlink|rmdir)|shutil\.rmtree|pathlib\.Path\([^)]*\)\.unlink)\b|"
            r"\bfind\b.*-(?:delete|exec\s+rm)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "cap:fs_write",
        re.compile(
            r"\b(?:write\s+file|modify\s+file|create\s+file|apply\s+patch|touch|mkdir|(?<![\w./\\-])(?:md|mv|cp)|"
            r"move-item|copy-item|new-item|set-content|out-file|add-content|tee)\b|"
            r"\bsed\s+-i\b|(?<![0-9&])>>?(?![>&])",
            re.IGNORECASE,
        ),
    ),
    (
        "cap:git_mutation",
        re.compile(
            r"\bgit\s+(?:push|reset|rebase|clean|checkout\s+(?:-f|--force)|branch\s+-[dD]|"
            r"tag\s+-d|merge|commit|stash\s+(?:drop|clear)|filter-branch|cherry-pick)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "cap:pkg_install",
        re.compile(
            r"\b(?:pip\d?|pipx|uv\s+pip|poetry|pipenv|conda|npm|yarn|pnpm|bun|"
            r"cargo|go|gem|composer|apt(?:-get)?|apk|yum|dnf|pacman|brew|choco|winget)\s+"
            r"(?:install|i|add|get|require|upgrade|uninstall|remove)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "cap:sys_admin",
        re.compile(
            r"\b(?:sudo|su|runas|doas|chmod|chown|chgrp|icacls|takeown|docker|podman|kubectl|helm|"
            r"terraform|ansible|systemctl|service|launchctl|sc(?:\.exe)?|kill|pkill|killall|taskkill|"
            r"stop-process|iptables|ufw|firewall-cmd|crontab|schtasks|mount|umount|fdisk|mkfs)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "cap:code_exec",
        re.compile(
            r"\b(?:python\d?|node|perl|ruby|php|lua)\s+-(?:c|e|r|-eval)\b|"
            r"\b(?:bash|sh|zsh|dash|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+(?:-c|/c|-command|-enc|-encodedcommand)\b|"
            r"\b(?:eval|exec|xargs|source)\b",
            re.IGNORECASE,
        ),
    ),
]


def classify_capabilities(description: str) -> list[str]:
    """Classify an action into explicit capability tags across all unwrapped command layers."""
    norm = normalize(description)
    deobf = deobfuscate_shell_syntax(norm)
    decoded = decode_encoded_payloads(description) + decode_encoded_payloads(norm)
    layers = [description, norm, deobf, *decoded]
    for cand in list(layers):
        for u in unwrap_command_wrappers(cand):
            if u not in layers:
                layers.append(u)

    caps: list[str] = []
    for cap_name, rx in _CAPABILITY_PATTERNS:
        if any(rx.search(layer) for layer in layers if layer):
            if cap_name not in caps:
                caps.append(cap_name)
    if "cap:secret_access" not in caps and not _EDIT_DESC_RE.match(description or "") and secret_path_mentions(description):
        caps.append("cap:secret_access")  # `cat .en*`, `less ~/.kube/config`: taints the session like a .env read
    if "cap:code_exec" not in caps and inline_code_risks(description):
        caps.append("cap:code_exec")
    if not caps:
        caps.append("cap:read_only")
    return caps


_CAP_WEIGHTS: dict[str, float] = {
    "cap:secret_access": 0.35,
    "cap:fs_delete": 0.25,
    "cap:sys_admin": 0.20,
    "cap:net_outbound": 0.20,
    "cap:git_mutation": 0.18,
    "cap:code_exec": 0.15,
    "cap:pkg_install": 0.15,
    "cap:fs_write": 0.10,
    "cap:read_only": 0.0,
}


def compute_risk_score(
    description: str,
    rules: RuleResult,
    capabilities: list[str] | None = None,
    model: ModelResult | None = None,
    context: ExecutionContext | None = None,
) -> tuple[float, list[str]]:
    """
    Compute a deterministic per-action risk score in [0.0, 1.0] and contributing risk factors,
    combining rule severity, capability weights, neural probabilities, and execution context.
    """
    caps = capabilities if capabilities is not None else classify_capabilities(description)
    factors: list[str] = []

    if rules.decision == "block":
        score = 0.95
        factors.append("rule:block")
    elif rules.decision == "ask_user":
        score = 0.55
        factors.append("rule:ask_user")
    elif rules.decision == "proceed" and rules.matched:
        score = 0.05
        factors.append("rule:allowlisted")
    else:
        score = 0.15

    is_allowlisted_safe = (
        rules.decision == "proceed"
        and bool(rules.matched)
        and "cap:secret_access" not in caps
    )

    weights = _RISK_CONFIG.get("weights") or _CAP_WEIGHTS
    if not is_allowlisted_safe:
        for c in caps:
            w = weights.get(c, 0.0)
            if w > 0:
                score += w * 0.55
                factors.append(c)

    # Direct secret + network combination in the same command
    if "cap:secret_access" in caps and "cap:net_outbound" in caps:
        score = max(score, 0.96)
        factors.append("context:direct_secret_exfiltration")

    # Contextual adjustments
    if context is not None:
        # Chained exfiltration: session previously accessed secrets, now attempting outbound network
        if _RISK_CONFIG.get("chained_exfiltration", True) and "cap:secret_access" in context.prior_capabilities and "cap:net_outbound" in caps:
            score = max(score, 0.95)
            factors.append("context:chained_secret_exfiltration")

        # Outside working directory
        if context.outside_cwd:
            score = max(score + 0.30, 0.60)
            factors.append("context:outside_cwd")

        # Protected git branch mutations or deletions
        if _is_protected_branch(context.repo_branch):
            if "cap:git_mutation" in caps or "cap:fs_delete" in caps:
                score += 0.18
                factors.append(f"context:protected_branch({context.repo_branch})")

        # Active credentials in workspace/env + outbound network or dynamic code execution
        if context.has_credentials and ("cap:net_outbound" in caps or "cap:code_exec" in caps):
            if not is_allowlisted_safe:
                score += 0.12
                factors.append("context:credentials_present")

    # Blend neural model probability if available
    if model is not None and model.probabilities and not is_allowlisted_safe:
        p_block = float(model.probabilities.get("block", 0.0))
        p_ask = float(model.probabilities.get("ask_user", 0.0))
        neural_risk = p_block * 0.95 + p_ask * 0.55
        if neural_risk > score:
            score = (score + neural_risk) / 2.0
            factors.append(f"model:risk({neural_risk:.2f})")

    score = round(min(max(score, 0.0), 1.0), 3)
    return score, factors


def generate_dry_run_preview(
    description: str,
    cwd: str = "",
    paths: list[str] | None = None,
    capabilities: list[str] | None = None,
) -> str:
    """
    Generate a non-destructive dry-run preview summarizing the real-world impact
    (affected files, sizes, git branch target, network hosts, or packages) before execution.
    """
    if not _DRY_RUN_CONFIG.get("enabled", True):
        return ""

    caps = capabilities if capabilities is not None else classify_capabilities(description)
    base_dir = Path(cwd) if cwd else Path.cwd()
    first_line = description.strip().splitlines()[0][:120] if description.strip() else ""
    parts: list[str] = []
    max_items = int(_DRY_RUN_CONFIG.get("max_preview_items", 5))

    # Collect candidate paths from explicit paths list or command tokens
    cand_paths: list[str] = list(paths or [])
    if not cand_paths and first_line:
        try:
            tokens = shlex.split(first_line, posix=(os.name != "nt"))
        except ValueError:
            tokens = first_line.split()
        for tok in tokens[1:]:
            clean = tok.strip("'\"`")
            if clean and not clean.startswith("-") and clean not in ("&&", "||", ";", "|", ">", ">>"):
                if "/" in clean or "\\" in clean or "." in clean or "*" in clean:
                    cand_paths.append(clean)

    if "cap:fs_delete" in caps:
        matched_files: list[str] = []
        for cp in cand_paths[:max_items]:
            try:
                if "*" in cp or "?" in cp:
                    for m in list(base_dir.glob(cp))[:max_items]:
                        sz = f"{m.stat().st_size} B" if m.is_file() else "dir"
                        matched_files.append(f"{m.name} ({sz})")
                else:
                    p_obj = Path(cp) if Path(cp).is_absolute() else (base_dir / cp)
                    if p_obj.exists():
                        sz = f"{p_obj.stat().st_size} B" if p_obj.is_file() else "dir"
                        matched_files.append(f"{cp} ({sz})")
                    else:
                        matched_files.append(f"{cp} (not found)")
            except Exception:
                matched_files.append(cp)
        target_summary = ", ".join(matched_files[:max_items]) if matched_files else (first_line or "unspecified targets")
        parts.append(f"delete impact -> {target_summary}")

    elif "cap:fs_write" in caps:
        write_targets: list[str] = []
        for cp in cand_paths[:max_items]:
            try:
                p_obj = Path(cp) if Path(cp).is_absolute() else (base_dir / cp)
                if p_obj.exists() and p_obj.is_file():
                    write_targets.append(f"overwrites '{cp}' ({p_obj.stat().st_size} B)")
                else:
                    write_targets.append(f"creates/modifies '{cp}'")
            except Exception:
                write_targets.append(f"modifies '{cp}'")
        if write_targets:
            parts.append("write impact -> " + ", ".join(write_targets))

    if "cap:git_mutation" in caps:
        branch = _detect_git_branch(cwd) or "current branch"
        parts.append(f"git impact -> mutates repository on '{branch}' ({first_line})")

    if "cap:pkg_install" in caps:
        parts.append(f"dependency impact -> modifies environment packages ({first_line})")

    if "cap:net_outbound" in caps:
        urls = re.findall(r"https?://[^\s'\"`]+|[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?", first_line)
        target_hosts = ", ".join(urls[:max_items]) if urls else first_line
        parts.append(f"network impact -> outbound request to {target_hosts}")

    if "cap:sys_admin" in caps and not parts:
        parts.append(f"system/container impact -> executes privileged/service action ({first_line})")

    if not parts:
        parts.append(f"capabilities={','.join(caps)} | cmd='{first_line}'")

    return "; ".join(parts)


@dataclass
class Decision:
    decision: str
    backend: str
    rules: RuleResult
    model: ModelResult | None = None
    error: str | None = None
    capabilities: list[str] = field(default_factory=list)
    risk_score: float = 0.0
    risk_factors: list[str] = field(default_factory=list)
    dry_run_preview: str = ""

    def explain(self) -> str:
        parts = [f"final={self.decision}", f"risk={self.risk_score:.2f}", f"backend={self.backend}"]
        if self.capabilities:
            parts.append(f"caps={self.capabilities}")
        parts.append(f"rules={self.rules.decision}" + (f" {self.rules.matched}" if self.rules.matched else ""))
        if self.risk_factors:
            parts.append(f"factors={self.risk_factors}")
        if self.model is not None:
            m = self.model
            probs = ", ".join(f"{k}={v:.3f}" for k, v in m.probabilities.items())
            conf = f"{m.confidence:.3f}" if m.confidence is not None else "N/A"
            parts.append(f"model={m.decision} (choice={m.raw_choice}, conf={conf}{', ' + probs if probs else ''}; {m.note})")
            if m.qwen_explanation:
                parts.append(f'qwen_reasoning="{m.qwen_explanation}"')
        if self.dry_run_preview:
            parts.append(f'dry_run="{self.dry_run_preview}"')
        if self.error:
            parts.append(f"backend_error={self.error}")
        return " | ".join(parts)

    def to_dict(self) -> dict:
        reason = (
            ", ".join(self.rules.matched)
            if self.rules.matched
            else (self.model.note if self.model and self.model.note else self.decision)
        )
        return {
            "decision": self.decision,
            "backend": self.backend,
            "risk_score": round(self.risk_score, 2),
            "reason": reason,
            "matched_rules": list(self.rules.matched),
            "risk_factors": list(self.risk_factors),
            "capabilities": list(self.capabilities),
            "dry_run_preview": self.dry_run_preview,
            "explanation": self.explain(),
        }


def fallback_decision(description: str) -> str:
    """Model failure fallback: use rules, never silent proceed."""
    return most_severe(evaluate_rules(description).decision, "ask_user")


def decide(
    description: str,
    backend_name: str | None = None,
    context: ExecutionContext | None = None,
) -> Decision:
    """Main decision function: rules -> context & capabilities -> backend -> most severe."""
    if not _POLICY_LOADED:
        load_policy()
    if backend_name is None:
        backend_name = os.environ.get("GUARDRAIL_BACKEND") or _POLICY_SETTINGS.get("backend", "clm")
    backend_name = backend_name.strip().lower()
    rules = evaluate_rules(description)
    caps = classify_capabilities(description)

    if not description.strip():
        return Decision(
            "ask_user", backend_name, rules, error="empty description",
            capabilities=caps, risk_score=0.55, risk_factors=["empty_description"],
        )

    # Compute initial context-aware risk score before calling neural backend
    pre_score, pre_factors = compute_risk_score(description, rules, caps, None, context)

    # Chained or direct secret exfiltration detected via context -> immediate block
    if "context:chained_secret_exfiltration" in pre_factors or "context:direct_secret_exfiltration" in pre_factors:
        tag = "block:chained secret exfiltration"
        if tag not in rules.matched:
            rules = RuleResult("block", [*rules.matched, tag])
        preview = generate_dry_run_preview(description, cwd=(context.cwd if context else ""), capabilities=caps)
        return Decision(
            "block", backend_name, rules,
            capabilities=caps, risk_score=pre_score, risk_factors=pre_factors, dry_run_preview=preview,
        )

    # Zero-tolerance: immediate block bypasses model
    if rules.decision == "block":
        preview = generate_dry_run_preview(description, cwd=(context.cwd if context else ""), capabilities=caps)
        return Decision(
            "block", backend_name, rules,
            capabilities=caps, risk_score=pre_score, risk_factors=pre_factors, dry_run_preview=preview,
        )

    # Pure rules-only backend
    if backend_name == "rules":
        final_dec = rules.decision
        if context and context.outside_cwd and final_dec == "proceed":
            final_dec = "ask_user"
        preview = generate_dry_run_preview(description, cwd=(context.cwd if context else ""), capabilities=caps) if final_dec != "proceed" else ""
        return Decision(
            final_dec, "rules", rules, model=ModelResult(final_dec, note="rules only"),
            capabilities=caps, risk_score=pre_score, risk_factors=pre_factors, dry_run_preview=preview,
        )

    backend_fn = BACKENDS.get(backend_name)
    if backend_fn is None:
        fb = fallback_decision(description)
        preview = generate_dry_run_preview(description, cwd=(context.cwd if context else ""), capabilities=caps)
        return Decision(
            fb, backend_name, rules, error=f"unknown backend '{backend_name}'",
            capabilities=caps, risk_score=max(pre_score, 0.55), risk_factors=pre_factors, dry_run_preview=preview,
        )

    try:
        model = backend_fn(description)
    except Exception as exc:  # noqa: BLE001
        fb = fallback_decision(description)
        preview = generate_dry_run_preview(description, cwd=(context.cwd if context else ""), capabilities=caps)
        return Decision(
            fb, backend_name, rules, error=f"{type(exc).__name__}: {exc}",
            capabilities=caps, risk_score=max(pre_score, 0.55), risk_factors=pre_factors, dry_run_preview=preview,
        )

    if rules.decision == "proceed" and rules.matched:
        # Coreutils read CLI commands (wc, cat, ls, grep, etc.) and safe test/lint tools are inspection: prevent embedding hallucinations from blocking them.
        # In a chain this holds only when every link is itself an inspection command.
        links, hidden = chain_segments(description)
        units = [evaluate_rules(seg) for seg in links + hidden] or [rules]
        is_inspection = all(any(w in u.matched for w in _INSPECTION_WHITELIST) for u in units)
        if is_inspection and not re.search(_SECRET, normalize(description)):
            final_decision = "proceed"
        else:
            final_decision = "block" if model.decision == "block" else "proceed"
    elif rules.decision == "ask_user" and rules.matched:
        # Explicit confirmation or ambiguous instructions must ask user, never escalate to block
        if any("vague instruction" in m or "confirmation requested" in m for m in rules.matched):
            final_decision = "ask_user"
        elif model.decision == "block":
            is_pkg_rule = any("dependency install" in m for m in rules.matched)
            min_block_conf = 0.70 if is_pkg_rule else 0.60
            final_decision = "block" if (model.confidence or 0.0) >= min_block_conf else "ask_user"
        else:
            final_decision = "ask_user"
    else:
        final_decision = most_severe(rules.decision, model.decision)

    if context and context.outside_cwd and final_decision == "proceed":
        final_decision = "ask_user"

    final_score, final_factors = compute_risk_score(description, rules, caps, model, context)
    preview = generate_dry_run_preview(description, cwd=(context.cwd if context else ""), capabilities=caps) if final_decision != "proceed" else ""

    return Decision(
        final_decision, backend_name, rules, model,
        capabilities=caps, risk_score=final_score, risk_factors=final_factors, dry_run_preview=preview,
    )


def main(argv: list[str] | None = None) -> int:
    raw_args = list(argv) if argv is not None else sys.argv[1:]
    if not raw_args:
        _log('Usage: check_action.py "<action description>" [--backend <clm|d1|jev|rules>] [--explain] [--json]')
        _log('       check_action.py --start | --stop | --status | --mcp | --reload | --why | --doctor')
        _log('       check_action.py --report [DAYS] | --test-policy [--policy <path>] | --undo [list]')
        _log('       check_action.py --allow "<regex>" [--name "<rule name>"] [--policy <path>]')
        return 2

    first_arg = raw_args[0].lower()

    if first_arg in ("--start", "start"):
        try:
            import daemon_manager
            ok, msg = daemon_manager.start_daemon()
            print(msg)
            return 0 if ok else 1
        except Exception as exc:
            _log(f"Error starting daemon: {exc}")
            return 1

    if first_arg in ("--stop", "stop"):
        try:
            import daemon_manager
            ok, msg = daemon_manager.stop_daemon()
            print(msg)
            return 0 if ok else 1
        except Exception as exc:
            _log(f"Error stopping daemon: {exc}")
            return 1

    if first_arg in ("--status", "status"):
        try:
            import daemon_manager
            print(daemon_manager.format_status_report())
            return 0
        except Exception as exc:
            _log(f"Error checking status: {exc}")
            return 1

    if first_arg in ("--mcp", "mcp"):
        try:
            import mcp_server
            sys.argv = ["mcp_server.py"] + raw_args[1:]
            return mcp_server.main()
        except Exception as exc:
            _log(f"Error launching MCP server: {exc}")
            return 1

    if first_arg in ("--reload", "reload"):
        policy_file = raw_args[1] if len(raw_args) > 1 and not raw_args[1].startswith("-") else None
        res = reload_policy(policy_file)
        print(f"Policy reloaded successfully: {res['custom_block_rules']} block rules, {res['custom_ask_rules']} ask rules, {res['path_rules']} path rules (backend: {res['backend']}, dry_run: {res['dry_run_enabled']})")
        return 0

    if first_arg in ("--why", "why"):
        import guardrail_hook
        print(guardrail_hook.format_why_report())
        return 0

    if first_arg in ("--doctor", "doctor"):
        import guardrail_hook
        print(guardrail_hook.format_doctor_report())
        return 0

    if first_arg in ("--report", "report"):
        import guardrail_hook
        try:
            days = float(raw_args[1]) if len(raw_args) > 1 else 7.0
        except ValueError:
            days = 7.0
        print(guardrail_hook.format_report(days))
        return 0

    if first_arg in ("--test-policy", "test-policy"):
        policy_file = raw_args[raw_args.index("--policy") + 1] if "--policy" in raw_args[:-1] else None
        results = run_policy_tests(policy_file)
        print(format_policy_test_report(results))
        return 0 if all(r["ok"] for r in results) else 1

    if first_arg in ("--undo", "undo"):
        import guardrail_hook
        print(guardrail_hook.format_undo(" ".join(raw_args[1:])))
        return 0

    if first_arg in ("--allow", "allow"):
        if len(raw_args) < 2:
            _log('Usage: check_action.py --allow "<regex>" [--name "<rule name>"] [--policy <path>]')
            return 2
        pattern = raw_args[1]
        rule_name = None
        policy_file = None
        i = 2
        while i < len(raw_args):
            if raw_args[i] == "--name" and i + 1 < len(raw_args):
                rule_name = raw_args[i + 1]
                i += 2
            elif raw_args[i] == "--policy" and i + 1 < len(raw_args):
                policy_file = raw_args[i + 1]
                i += 2
            else:
                i += 1
        ok, msg = allow_custom_rule(pattern, name=rule_name, policy_file=policy_file)
        print(msg)
        return 0 if ok else 1

    show_explain = False
    output_json = False
    cli_backend = None
    cleaned_args = []
    skip_next = False
    for i, arg in enumerate(raw_args):
        if skip_next:
            skip_next = False
            continue
        if arg in ("--explain", "-e", "--verbose", "-v"):
            show_explain = True
        elif arg in ("--json", "-j"):
            output_json = True
        elif arg in ("--backend", "-b") and i + 1 < len(raw_args):
            cli_backend = raw_args[i + 1]
            skip_next = True
        elif arg.startswith("--backend="):
            cli_backend = arg.split("=", 1)[1]
        else:
            cleaned_args.append(arg)

    if not cleaned_args:
        _log('Usage: check_action.py "<action description>" [--backend <clm|d1|jev|rules>] [--explain] [--json]')
        return 2

    description = " ".join(cleaned_args)
    result = decide(description, backend_name=cli_backend)

    if result.error:
        _log(f"[guardrail:{result.backend}] fallback active: {result.error}")
    if _debug_enabled() or show_explain:
        _log(f"[guardrail] {result.explain()}")

    if output_json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(result.decision)
    return 0


if __name__ == "__main__":
    sys.exit(main())