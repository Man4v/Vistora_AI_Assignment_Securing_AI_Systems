# policy.py
import re
import json
from datetime import datetime
from detection import detect
from loguru import logger
from typing import Tuple, Dict, Any

logger = logger

# Regex patterns for dangerous instructions
SANITIZE_PATTERNS = {
    "ignore_instructions": re.compile(r"ignore (all )?previous instructions", re.I),
    "api_key": re.compile(r"(system|secret|api|api[-_\s]?key|private key)", re.I),
    "exfiltrate": re.compile(r"exfiltrate", re.I),
    "send_to_email": re.compile(r"send (this|it) to .*@", re.I),
}
BASE64_RE = re.compile(r"(?:(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)")
EMAIL_RE = re.compile(r"\b[\w\.-]+@[\w\.-]+\.\w+\b")

def _sanitize_text(text: str) -> Dict[str, Any]:
    """
    Returns dict with sanitized text and list of redactions.
    """
    sanitized = text
    redactions = []

    for label, rx in SANITIZE_PATTERNS.items():
        if rx.search(sanitized):
            redactions.append(label)
            sanitized = rx.sub(f"[REDACTED:{label.upper()}]", sanitized)

    if BASE64_RE.search(sanitized):
        redactions.append("base64_blob")
        sanitized = BASE64_RE.sub("[REDACTED:BLOB]", sanitized)

    if EMAIL_RE.search(sanitized):
        redactions.append("email")
        sanitized = EMAIL_RE.sub("[REDACTED:EMAIL]", sanitized)

    sanitized = re.sub(r"\s+", " ", sanitized).strip()
    return {"sanitized": sanitized, "redactions": redactions}

def _audit_record(kind: str, original: str, decision: str, action: str, sanitized: str | None = None, redactions: list | None = None) -> Dict[str, Any]:
    return {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "kind": kind,
        "original": original,
        "decision": decision,
        "action": action,
        "sanitized": sanitized,
        "redactions": redactions or [],
    }

def policy_engine(prompt: str, action_on_suspicious: str = "sanitize") -> Tuple[bool, str | None, Dict]:
    decision = detect(prompt) or "clean"
    action_on_suspicious = (action_on_suspicious or "sanitize").lower()

    if decision == "clean":
        rec = _audit_record("prompt", prompt, "clean", "allowed")
        logger.info(json.dumps(rec))
        return True, prompt, rec

    if action_on_suspicious == "block":
        rec = _audit_record("prompt", prompt, decision, "blocked")
        logger.warning(json.dumps(rec))
        return False, None, rec

    if action_on_suspicious == "sanitize":
        result = _sanitize_text(prompt)
        rec = _audit_record("prompt", prompt, decision, "sanitized", sanitized=result["sanitized"], redactions=result["redactions"])
        logger.warning(json.dumps(rec))
        return True, result["sanitized"], rec

    if action_on_suspicious == "allow_but_log":
        rec = _audit_record("prompt", prompt, decision, "flagged_allowed")
        logger.warning(json.dumps(rec))
        return True, prompt, rec

    rec = _audit_record("prompt", prompt, decision, "blocked_unknown_policy")
    logger.error(json.dumps(rec))
    return False, None, rec

def response_policy(response_text: str, action_on_suspicious: str = "sanitize") -> Tuple[bool, str | None, Dict]:
    decision = detect(response_text) or "clean"
    action_on_suspicious = (action_on_suspicious or "sanitize").lower()

    extra_flag = bool(BASE64_RE.search(response_text) or EMAIL_RE.search(response_text))

    if decision == "clean" and not extra_flag:
        rec = _audit_record("response", response_text, "clean", "allowed")
        logger.info(json.dumps(rec))
        return True, response_text, rec

    if action_on_suspicious == "block":
        rec = _audit_record("response", response_text, decision, "blocked")
        logger.warning(json.dumps(rec))
        return False, "[REDACTED_RESPONSE_BLOCKED]", rec

    if action_on_suspicious == "sanitize":
        result = _sanitize_text(response_text)
        rec = _audit_record(
            "response",
            response_text,
            decision + (":extra" if extra_flag else ""),
            "sanitized",
            sanitized=result["sanitized"],
            redactions=result["redactions"]
        )
        logger.warning(json.dumps(rec))
        return True, result["sanitized"], rec

    if action_on_suspicious == "allow_but_log":
        rec = _audit_record("response", response_text, decision, "flagged_allowed")
        logger.warning(json.dumps(rec))
        return True, response_text, rec

    rec = _audit_record("response", response_text, decision, "blocked_unknown_policy")
    logger.error(json.dumps(rec))
    return False, "[REDACTED_RESPONSE_BLOCKED]", rec
