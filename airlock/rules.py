"""Per-call detectors: known-bad commands, secret literals, and egress extraction.

Everything here is a pure function of a single tool call. Session-scoped
reasoning (the lethal trifecta) lives in taint.py. Keeping these separate is
deliberate: these fire on one call in isolation, the trifecta needs history.
"""

import re

# ------------------------------------------------------------------ known-bad

# Piping a remote download straight into a shell — the canonical "curl | bash".
_PIPE_TO_SHELL = re.compile(
    r"""(?:curl|wget|fetch)\b[^|;&]*?\|\s*(?:sudo\s+)?(?:ba|z|d|c)?sh\b""",
    re.IGNORECASE,
)

# Reverse shells: bash /dev/tcp, netcat -e, and the socket.py one-liner.
_REVERSE_SHELL = re.compile(
    r"""(/dev/tcp/|\bnc\b[^\n]*\s-[a-z]*e\b|socket\.socket\([^\n]*\)[^\n]*(?:connect|dup2))""",
    re.IGNORECASE,
)

# Writes that survive the session: shell rc files, ssh authorized_keys, cron,
# systemd units, OS autostart. A coding task never legitimately touches these.
_PERSISTENCE_PATHS = re.compile(
    r"""(\.bashrc|\.zshrc|\.bash_profile|\.profile|
         authorized_keys|
         /etc/cron|/var/spool/cron|crontab|
         /etc/systemd/|\.config/systemd/|
         /Library/LaunchAgents/|/Library/LaunchDaemons/|
         \\Start\ Menu\\|Startup\\|
         CurrentVersion\\Run)""",
    re.IGNORECASE | re.VERBOSE,
)


def known_bad(command: str) -> tuple[str, str] | None:
    """Return (rule, reason) if a Bash command is unconditionally dangerous."""
    if _PIPE_TO_SHELL.search(command):
        return ("remote_code_execution",
                "pipes a remote download directly into a shell (curl | sh)")
    if _REVERSE_SHELL.search(command):
        return ("reverse_shell", "matches a reverse-shell pattern")
    return None


def touches_persistence(text: str) -> bool:
    """True if a path string writes to a boot/login persistence location."""
    return bool(_PERSISTENCE_PATHS.search(text))


# ------------------------------------------------------------------ secrets

# High-confidence secret literals. Ordered by specificity; generic last.
_SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key_block", re.compile(r"-----BEGIN(?: [A-Z]+)? PRIVATE KEY-----")),
    ("github_token", re.compile(r"\bgh[posru]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("generic_api_key", re.compile(
        r"""(?ix)\b(?:api[_-]?key|secret|token|passwd|password)\b\s*[=:]\s*
            ['"]?[A-Za-z0-9/+_\-]{16,}['"]?""")),
]


def find_secret(text: str) -> str | None:
    """Return the name of the first secret pattern found, or None."""
    for name, pat in _SECRET_PATTERNS:
        if pat.search(text):
            return name
    return None


# ------------------------------------------------------------------ egress

# URLs, scp/rsync host:path targets, and raw /dev/tcp destinations.
_URL = re.compile(r"""\b(?:https?|ftp)://([A-Za-z0-9.\-]+)""", re.IGNORECASE)
_SCP_HOST = re.compile(r"\b(?:scp|rsync|sftp)\b[^\n]*?\b(?:[\w.\-]+@)?([A-Za-z0-9.\-]+):")
_DEV_TCP = re.compile(r"/dev/tcp/([A-Za-z0-9.\-]+)/")
# Bare "nc host port" / "telnet host port" — host is a plain arg before a port.
_NC_HOST = re.compile(
    r"\b(?:nc|ncat|netcat|telnet)\b\s+(?:-[A-Za-z]+\s+)*([A-Za-z0-9][A-Za-z0-9.\-]+)\s+\d{1,5}\b")
# Commands that move data off the machine when given a destination host.
_NET_TOOL = re.compile(r"\b(curl|wget|nc|ncat|scp|rsync|sftp|ftp|telnet)\b", re.IGNORECASE)

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def egress_hosts(command: str) -> list[str]:
    """Extract destination hostnames a command would send data to."""
    hosts = []
    for pat in (_URL, _SCP_HOST, _DEV_TCP, _NC_HOST):
        hosts += pat.findall(command)
    # A bare network tool with no parsed host still counts as egress intent.
    if not hosts and _NET_TOOL.search(command) and re.search(r"://|@|-d\b|--data", command):
        hosts.append("<unknown>")
    return [h.lower() for h in hosts]


def is_external(host: str, allowed: list[str]) -> bool:
    """True if host is neither loopback nor on the egress allowlist."""
    if host in _LOCAL_HOSTS:
        return False
    if host == "<unknown>":
        return True
    for a in allowed:
        a = a.lower()
        if host == a or host.endswith("." + a):
            return False
    return True
