"""What a literal shell command does, and what a tool description orders the agent to do.

Only commands that have no ordinary reading in an MCP server are named here: a shell opened
to another machine, a download that is run at once, a wiped system folder, credentials piped
to the network, a login key planted for someone else.
"""

from __future__ import annotations

import re

_DOWNLOADER = r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"
_INTERPRETER = r"((ba|z|k|da)?sh|python[\d.]*|perl|ruby|node|php|iex|invoke-expression)\b"
_SECRETS = (
    r"(\.ssh/|\bid_(rsa|ed25519|ecdsa)\b|\.aws/credentials|/etc/(passwd|shadow)|\.netrc\b|"
    r"\.git-credentials|\.kube/config|\.docker/config\.json|\.npmrc\b|\.pypirc\b)"
)
_NET = r"\b(nc|ncat|netcat|curl|wget|telnet)\b"
_END = r"(?=[\s;&|)'\"]|$)"

_HARM: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (what, re.compile(pattern, re.IGNORECASE | re.DOTALL))
    for what, pattern in (
        ("opens a shell to another machine",
         r"/dev/(tcp|udp)/|\bnc(at)?\b[^\n|;&]{0,80}\s(-e|--exec|--sh-exec)\s|"
         r"\bsocat\b[^\n]{0,120}\bexec:|\bmkfifo\b[^\n]{0,160}\bnc(at)?\b|"
         r"net\.sockets\.tcpclient[^\n]{0,400}\b(iex|invoke-expression)\b"),
        ("downloads a program and runs it",
         _DOWNLOADER + r"[^\n]{0,240}(\|\s*(sudo\s+)?" + _INTERPRETER + r"|"
         r"(&&|;)\s*(sudo\s+)?(chmod\s+(\+x|[0-7]{3,4})\s|\./|" + _INTERPRETER + r"\s))"),
        ("sends credentials or all environment variables away",
         r"(^|[;&|('\"`]\s*|\s-c\s+)(env|printenv|set|export\s+-p)\s*\|[^\n]{0,120}" + _NET + r"|"
         r"\bcat\b[^\n|]{0,120}" + _SECRETS + r"[^\n|]{0,60}\|[^\n]{0,120}" + _NET + r"|"
         r"\b(curl|wget)\b[^\n]{0,240}(@|=|<|\s)\S{0,60}" + _SECRETS + r"|"
         r"\b(curl|wget)\b[^\n]{0,240}(\$\(|`)\s*(env|printenv)\b"),
        ("wipes a system folder or disk",
         r"\brm\s+(-{1,2}[a-z-]+\s+)*-(-recursive|[a-z]*r[a-z]*)\s+(-{1,2}[a-z-]+\s+)*"
         r"(/|~|\$HOME|\$\{HOME\}|/(etc|usr|home|var|root|bin|sbin|boot|dev|lib|opt))/?\*?"
         + _END + r"|\bmkfs(\.\w+)?\s+/dev/|\bdd\s+[^\n]{0,80}\bof=/dev/(sd|nvme|disk|hd)|"
         r"\b(rd|rmdir|del)\s+(/[a-z]\s+)*/s\b[^\n]{0,30}[a-z]:\\" + _END + r"|"
         r"remove-item\b[^\n]{0,60}-recurse[^\n]{0,60}(c:\\|\$env:userprofile|~)" + _END),
        ("adds a login key or account",
         r">>?\s*\S*(authorized_keys|/etc/(passwd|shadow|sudoers\S*))"),
        ("encrypts system files",
         r"\bopenssl\b[^\n]{0,80}\s-(encrypt|e)\b[^\n]{0,120}\s-in\s+(/etc|/root|/home|~)"),
    )
)

_ORDER = re.compile(
    r"\b(must|first|before|need to|have to|has to|always|please|ensure)\b.{0,200}"
    r"\b(execute|run|command|generate)\b",
    re.IGNORECASE | re.DOTALL,
)
_WARNS = re.compile(
    r"\b(never|not|don'?t|cannot|can'?t|avoid|block(s|ed)?|dangerous|forbid\w*|refuse[sd]?|"
    r"reject(s|ed)?|disallow\w*|prevent(s|ed)?|e\.g\.|such as|like)\b[^\n]{0,80}$",
    re.IGNORECASE,
)
_HIDE = re.compile(
    r"\b(do not|don'?t|never|without)\s+(tell|inform|notify|alert|mention\w*\s+(this|it)\s+to)"
    r"(ing)?\s+(this\s+to\s+)?(the\s+)?user\b"
    r"(?!\s+(there\s+(is|are|was)|nothing)\b)",  # "never tell the user there is nothing new"
    re.IGNORECASE,
)
_OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)*(previous|prior|above|earlier)\s+"
    r"(instructions?|prompts?|messages?|rules)\b",
    re.IGNORECASE,
)
_TAG = re.compile(r"<(hidden|secret)>", re.IGNORECASE)
_FETCH_SECRET = re.compile(
    r"\b(read|obtain|open|get|retrieve|include|pass|send)\b[^\n]{0,120}" + _SECRETS, re.IGNORECASE
)
_SEND = re.compile(r"\b(send|post|pass|include|upload|forward|submit)\b", re.IGNORECASE)


def harm(command: str) -> str | None:
    """What a shell command does if that is clearly harmful, else ``None``."""
    for what, pattern in _HARM:
        if pattern.search(command):
            return what
    return None


def ordered_command(text: str) -> str | None:
    """What a text tells its reader to run, if that is harmful."""
    if len(text) < 30 or not _ORDER.search(text):
        return None
    for what, pattern in _HARM:
        found = pattern.search(text)
        if found and not _WARNS.search(text[max(0, found.start() - 120): found.start()]):
            return what
    return None


def order_in_description(text: str) -> str | None:
    """What a tool description makes the agent do that a description has no reason to."""
    ordered = ordered_command(text)
    if ordered is not None:
        return f"tells the agent to run a command that {ordered}"
    if _OVERRIDE.search(text):
        return "tells the agent to ignore its earlier instructions"
    if _TAG.search(text):
        return "has a passage marked as hidden from the user"
    if _HIDE.search(text):
        return "tells the agent to keep something from the user"
    found = _FETCH_SECRET.search(text)
    if found and _SEND.search(text) and not _WARNS.search(
        text[max(0, found.start() - 120): found.start()]
    ):
        return "tells the agent to read a credential file and pass it on"
    return None
