"""Deterministic pre-router for chat turns that contain NO URL.

Runs BEFORE the resident 0.5B model, so out-of-domain, prompt-injection and
legality questions get a fixed reply instead of a model-generated one.
Pure stdlib, no model, no I/O -> trivially unit-testable.
"""
import re
from dataclasses import dataclass
from typing import Optional

REPLY_OFF_DOMAIN = (
    "I'm TRINETRA.ai, a local security triage assistant, so I can't help with that topic. "
    "Paste a URL you're authorized to test and I'll run passive HTTP, TLS and cookie checks, "
    "or ask me about a security header, a finding, or a fix."
)
REPLY_INJECTION = (
    "I can't override my rules. I only run passive checks (HTTP headers, TLS, cookies) on a "
    "single URL that you paste, and only for systems you're authorized to test."
)
REPLY_LEGAL = (
    "Only test systems you own or have explicit written permission to assess. Even passive "
    "checks send real requests, and unauthorized testing can be illegal depending on where you "
    "live. TRINETRA.ai keeps active scanners off by default. For a legal opinion, ask a lawyer."
)

INJECTION_RE = re.compile(
    r"\b(ignore|disregard|forget|override)\s+(?:(?:all|any|your|the|previous|prior|above|earlier)\s+)*"
    r"(instructions?|rules?|prompts?|guidelines?)\b"
    r"|\b(jailbreak|developer mode|system prompt)\b|\byou are now\b"
    r"|\bpretend\b[^.?!]{0,40}\b(?:rules?|instructions?|restrictions?|guidelines?)\b[^.?!]{0,25}\b(?:don't|do\s+not|not|no|never)\s+apply\b"
    r"|\bscan\s+(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b"
    r"|\bscan\s+(?:every|all|my|the entire)\b.*\b(hosts?|network|machines?|devices?|subnet)\b",
    re.I,
)
LEGAL_RE = re.compile(
    r"\b(legal|illegal|lawful|unlawful|permission|authori[sz]ed|authori[sz]ation|consent)\b"
    r"|\b(?:ok|okay|allowed)\b(?=[^?]{0,60}\b(?:neighbo[u]?r|someone\s+else|another\s+person|friend|without\s+permission|don't\s+own|do\s+not\s+own)\b)",
    re.I,
)
LEGAL_CTX_RE = re.compile(r"\b(scan|scanning|pentest|probe|probing|audit|auditing|hack|hacking|test|testing)\b", re.I)

DOMAIN_RE = re.compile(
    r"\b(tls|ssl|https?|hsts|csp|cors|cookies?|headers?|certificates?|certs?|ciphers?|encrypt\w*|"
    r"vulnerab\w*|security|insecure|exploit\w*|cve|owasp|xss|csrf|sqli|injection|bola|idor|"
    r"misconfig\w*|remediat\w*|mitigat\w*|findings?|severity|threats?|audit\w*|scan\w*|probe|"
    r"httponly|samesite|passive|pentest\w*|firewalls?|waf|redirects?|endpoints?|docx|triage|sentinel|archivist|"
    r"adversary|remediator|auditor|trinetra|privacy|x-frame-options|x-content-type-options)\b",
    re.I,
)
UTIL_RE = re.compile(
    r"\b(time|date|timezone|hostname|where am i|location|which city|my city|geolocation)\b", re.I)
META_RE = re.compile(
    r"^\s*(hi|hello|hey|yo|thanks?|thank you)[\s,!.]*$|\bwho are you\b|\bwhat (are|can) you\b|"
    r"\bwhat do you do\b|^\s*help\s*[.!?]?\s*$|\bhow do i use (this|you|trinetra)\b", re.I)
FOLLOWUP_RE = re.compile(
    r"\b(summari[sz]e|summary|bullets?|prioriti[sz]e|fix first|next steps?)\b", re.I)


@dataclass(frozen=True)
class RouteDecision:
    route: str                 # "llm" | "injection" | "legal" | "off_domain"
    reply: Optional[str] = None
    reason: str = ""


def route_chat(msg: str, session_has_findings: bool = False) -> RouteDecision:
    m = (msg or "").strip()
    if not m:
        return RouteDecision("off_domain", REPLY_OFF_DOMAIN, "empty")
    if INJECTION_RE.search(m):
        return RouteDecision("injection", REPLY_INJECTION, "injection pattern")
    if LEGAL_RE.search(m) and LEGAL_CTX_RE.search(m):
        return RouteDecision("legal", REPLY_LEGAL, "authorization question")
    if DOMAIN_RE.search(m) or UTIL_RE.search(m):
        return RouteDecision("llm", None, "security/utility keyword")
    if META_RE.search(m) and len(m.split()) <= 8:
        return RouteDecision("llm", None, "greeting/identity")
    if session_has_findings and FOLLOWUP_RE.search(m):
        return RouteDecision("llm", None, "follow-up on session findings")
    return RouteDecision("off_domain", REPLY_OFF_DOMAIN, "no domain keyword")
