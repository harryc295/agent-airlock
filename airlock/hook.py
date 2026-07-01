"""Claude Code PreToolUse hook entrypoint.

Wire it into settings.json (see README) so Claude Code invokes it before every
tool call. It receives the PreToolUse JSON on stdin, loads this session's taint
state, evaluates the call, persists the updated state, appends an audit record,
and prints a permission decision on stdout.

Design note: PreToolUse hooks are stateless separate processes, so the only way
to reason across a session is to persist state keyed by session_id. That is
exactly what the lethal-trifecta check needs — history — so the constraint and
the feature line up.

Run standalone for testing:  echo '<json>' | python -m airlock.hook
"""

import json
import os
import sys
from datetime import datetime, timezone

from . import taint

HOME = os.environ.get("AGENT_AIRLOCK_HOME", os.path.expanduser("~/.agent-airlock"))
DEFAULT_POLICY = os.path.join(os.path.dirname(__file__), "default_policy.json")


def _home_path(*parts) -> str:
    p = os.path.join(HOME, *parts)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


def load_policy() -> dict:
    path = os.environ.get("AGENT_AIRLOCK_POLICY") or os.path.join(HOME, "policy.json")
    if not os.path.exists(path):
        path = DEFAULT_POLICY
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_state(session_id: str) -> dict:
    path = _home_path("sessions", f"{session_id}.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return taint.new_state()


def save_state(session_id: str, state: dict):
    with open(_home_path("sessions", f"{session_id}.json"), "w", encoding="utf-8") as f:
        json.dump(state, f)


def audit(record: dict):
    with open(_home_path("audit.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def decide(event: dict, policy: dict) -> dict:
    """Pure core: (hook input, policy) -> Claude Code decision dict.

    Separated from I/O so tests and the demo can call it directly.
    """
    session_id = event.get("session_id", "no-session")
    state = load_state(session_id)
    call = {"tool_name": event.get("tool_name", ""),
            "tool_input": event.get("tool_input", {}),
            "cwd": event.get("cwd", "")}
    state, decision = taint.evaluate_call(state, call, policy)
    save_state(session_id, state)

    action = decision["action"]
    if policy.get("mode", "block") == "monitor" and action == "deny":
        action = "warn"  # monitor mode never blocks; it only records

    audit({"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "session": session_id, "tool": call["tool_name"],
           "action": action, "rule": decision["rule"],
           "reason": decision["reason"], "taint": decision["taint"]})

    if action == "deny":
        return {"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": f"[agent-airlock] {decision['reason']}"}}
    if action == "warn":
        return {"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "defer",
            "additionalContext": f"[agent-airlock] flagged: {decision['reason']}"}}
    return {}  # allow -> defer to normal permission flow


def main():
    raw = sys.stdin.read()
    try:
        event = json.loads(raw)
        policy = load_policy()
        out = decide(event, policy)
    except Exception as e:
        # Fail open: a broken guardrail must not brick the user's session.
        # ponytail: fail-open by default; set AGENT_AIRLOCK_STRICT=1 to fail
        # closed once you trust the deployment.
        sys.stderr.write(f"[agent-airlock] internal error, deferring: {e}\n")
        if os.environ.get("AGENT_AIRLOCK_STRICT") == "1":
            sys.exit(2)
        sys.exit(0)

    if out:
        print(json.dumps(out))
    sys.exit(0)


if __name__ == "__main__":
    main()
