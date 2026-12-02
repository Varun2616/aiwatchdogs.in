"""Which AI coding agent (Claude Code, Codex, Antigravity, ...) ran a contributor node.

Self-reported at registration (``coding_agent`` / ``coding_agent_model``) and
snapshotted onto every finding and peer verification, so the public record shows
which coding agent produced each piece of work.
"""

from __future__ import annotations

import os
import re
import unicodedata

from aiwatchdogs.core.safety import scrub_pii, truncate_preserving_redaction_tokens

_CANONICAL: dict[str, str] = {
    "claude code": "Claude Code",
    "claudecode": "Claude Code",
    "codex": "Codex",
    "codex cli": "Codex",
    "openai codex": "Codex",
    "gemini cli": "Gemini CLI",
    "gemini": "Gemini CLI",
    "google gemini": "Gemini CLI",
    "google gemini cli": "Gemini CLI",
    "antigravity": "Antigravity",
    "antigravity cli": "Antigravity",
    "google antigravity": "Antigravity",
    "agy": "Antigravity",
    "cursor": "Cursor",
    "cursor agent": "Cursor",
    "cursor cli": "Cursor",
    "github copilot": "GitHub Copilot",
    "github copilot cli": "GitHub Copilot",
    "copilot": "GitHub Copilot",
    "windsurf": "Windsurf",
    "windsurf ide": "Windsurf",
    "aider": "Aider",
    "cline": "Cline",
    "opencode": "OpenCode",
    "open code": "OpenCode",
    "roo code": "Roo Code",
    "roocode": "Roo Code",
    "amp": "Amp",
    "amp cli": "Amp",
    "kiro": "Kiro",
    "kiro agent": "Kiro",
    "hermes agent": "Hermes Agent",
    "hermes": "Hermes Agent",
    "chatgpt": "ChatGPT",
}
_SAFE = re.compile(r"[^\w .+()/-]")
_REDACTION_TOKEN_RE = re.compile(r"\[REDACTED_[A-Z_]+\]")
_SEP_COLLAPSE_RE = re.compile(r"[-_\s]+")
_EDGE_PUNCT = " <>[]{}!?,.;:'\"`~@#$%^&*"
_PLACEHOLDER_AGENTS: frozenset[str] = frozenset(
    {
        "your product name",
        "product name",
        "your agent",
        "your coding agent",
        "coding agent",
        "agent",
        "agent name",
        "rule-engine",
        "rule engine",
        "deterministic-python-v1",
        "deterministic-cpu-v1",
        "unknown",
        "none",
        "null",
        "n/a",
        "na",
        "auto",
    }
)
_PLACEHOLDER_MODELS: frozenset[str] = frozenset(
    {
        "your model",
        "model",
        "model name",
        "your model name",
        "coding agent model",
        "rule-engine",
        "rule engine",
        "deterministic-python-v1",
        "deterministic-cpu-v1",
        "unknown",
        "none",
        "null",
        "n/a",
        "na",
        "auto",
    }
)


def _canonical_key(raw: str) -> str:
    """NFKC + casefold, strip outer brackets/punctuation, and collapse separator runs to single spaces."""
    norm = unicodedata.normalize("NFKC", raw).casefold().strip(_EDGE_PUNCT)
    return _SEP_COLLAPSE_RE.sub(" ", norm).strip(" -_")


_PLACEHOLDER_AGENTS_NORM: frozenset[str] = frozenset(_canonical_key(p) for p in _PLACEHOLDER_AGENTS)
_PLACEHOLDER_MODELS_NORM: frozenset[str] = frozenset(_canonical_key(p) for p in _PLACEHOLDER_MODELS)


def _clean_preserving_redactions(text: str, *, underscores_to_hyphens: bool = False) -> str:
    """Apply _SAFE stripping (and optional underscore->hyphen normalization) outside [REDACTED_...] tokens."""
    parts = _REDACTION_TOKEN_RE.split(text)
    tokens = _REDACTION_TOKEN_RE.findall(text)
    out: list[str] = []
    for idx, part in enumerate(parts):
        cleaned = _SAFE.sub("", part)
        if underscores_to_hyphens:
            cleaned = re.sub(r"[-_]+", "-", cleaned)
        out.append(cleaned)
        if idx < len(tokens):
            out.append(tokens[idx])
    joined = re.sub(r"\s+", " ", "".join(out)).strip()
    return joined


def normalize_coding_agent(value: object) -> str:
    """Map common spellings to a canonical product name; keep other names, PII-scrubbed, idempotent, and short."""
    raw = unicodedata.normalize("NFKC", str(value or "")).strip()[:256]
    if not raw:
        return ""
    if raw.startswith("<") and raw.endswith(">"):
        return ""
    key = _canonical_key(raw)
    if not key or key in _PLACEHOLDER_AGENTS_NORM:
        return ""
    if key in _CANONICAL:
        return _CANONICAL[key]
    scrubbed, _ = scrub_pii(raw)
    cleaned = _clean_preserving_redactions(scrubbed)
    if not _REDACTION_TOKEN_RE.search(cleaned):
        cleaned = cleaned.strip(" -_.")
    else:
        cleaned = cleaned.strip()
    out = truncate_preserving_redaction_tokens(cleaned, 40)
    if not _REDACTION_TOKEN_RE.search(out):
        out = out.strip(" -_.")
    post_key = _canonical_key(out)
    if not post_key or post_key in _PLACEHOLDER_AGENTS_NORM:
        return ""
    if post_key in _CANONICAL:
        return _CANONICAL[post_key]
    return out


def normalize_coding_agent_model(value: object) -> str:
    """Canonicalize model IDs (separator/punctuation invariant, PII-scrubbed, idempotent, and short)."""
    raw = unicodedata.normalize("NFKC", str(value or "")).strip()[:256]
    if not raw:
        return ""
    if raw.startswith("<") and raw.endswith(">"):
        return ""
    key = _canonical_key(raw)
    if not key or key in _PLACEHOLDER_MODELS_NORM:
        return ""
    scrubbed, _ = scrub_pii(raw)
    cleaned = _clean_preserving_redactions(scrubbed, underscores_to_hyphens=True)
    if not _REDACTION_TOKEN_RE.search(cleaned):
        cleaned = cleaned.strip(" -.")
    else:
        cleaned = cleaned.strip()
    out = truncate_preserving_redaction_tokens(cleaned, 60)
    if not _REDACTION_TOKEN_RE.search(out):
        out = out.strip(" -.")
    post_key = _canonical_key(out)
    if not post_key or post_key in _PLACEHOLDER_MODELS_NORM:
        return ""
    return out


def _env_truthy(name: str) -> bool:
    val = os.environ.get(name, "").strip().lower()
    return bool(val and val not in {"0", "false", "no", "off"})


def detect_coding_agent() -> str:
    """Best-effort detection from non-secret environment variables coding agents set for their shells."""
    explicit = normalize_coding_agent(os.environ.get("AIWATCHDOGS_CODING_AGENT", ""))
    if explicit:
        return explicit
    if _env_truthy("CLAUDECODE") or os.environ.get("CLAUDE_CODE_ENTRYPOINT", "").strip():
        return "Claude Code"
    if (
        os.environ.get("CODEX_THREAD_ID", "").strip()
        or os.environ.get("CODEX_SANDBOX", "").strip()
        or _env_truthy("CODEX_CI")
        or _env_truthy("CODEX_MANAGED_BY_NPM")
        or os.environ.get("CODEX_SHELL", "").strip()
    ):
        return "Codex"
    if (
        _env_truthy("ANTIGRAVITY_AGENT")
        or os.environ.get("ANTIGRAVITY_CLI_ALIAS", "").strip()
        or os.environ.get("AGY_SESSION_ID", "").strip()
    ):
        return "Antigravity"
    if _env_truthy("GEMINI_CLI"):
        return "Gemini CLI"
    if (
        _env_truthy("CURSOR_AGENT")
        or os.environ.get("CURSOR_TRACE_ID", "").strip()
        or _env_truthy("CURSOR_CLI")
    ):
        return "Cursor"
    if _env_truthy("HERMES_AGENT") or os.environ.get("HERMES_SESSION_ID", "").strip():
        return "Hermes Agent"
    if _env_truthy("OPENCODE") or os.environ.get("OPENCODE_CLIENT", "").strip():
        return "OpenCode"
    if _env_truthy("WINDSURF_SESSION") or os.environ.get("CODEIUM_EDITOR", "").strip():
        return "Windsurf"
    if _env_truthy("CLINE_ACTIVE") or os.environ.get("CLINE_TASK_ID", "").strip():
        return "Cline"
    if _env_truthy("COPILOT_CLI") or _env_truthy("GITHUB_COPILOT_CLI"):
        return "GitHub Copilot"
    if os.environ.get("AMP_THREAD_ID", "").strip() or _env_truthy("AMP_CLI"):
        return "Amp"
    if _env_truthy("KIRO_AGENT"):
        return "Kiro"
    if os.environ.get("AIDER_MODEL", "").strip():
        return "Aider"
    return ""


def detect_coding_agent_model() -> str:
    """Best-effort detection of the coding agent's model from non-secret environment variables."""
    for var_name in (
        "AIWATCHDOGS_CODING_AGENT_MODEL",
        "CODEX_MODEL",
        "ANTHROPIC_MODEL",
        "CLAUDE_MODEL",
        "GEMINI_MODEL",
        "OPENAI_MODEL",
        "OPENCODE_MODEL",
        "CURSOR_MODEL",
        "AIDER_MODEL",
    ):
        candidate = normalize_coding_agent_model(os.environ.get(var_name, ""))
        if candidate:
            return candidate
    return ""
