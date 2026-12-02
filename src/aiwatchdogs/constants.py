"""Canonical shared constants across CLI, Hub Desk, and CrowdsourceCompute protocol.

Keeping reserved handles, generic AI agent handles, and exclude-releaser task
release reasons in one module prevents divergence between client auto-detection,
desk registration, and protocol handlers.
"""

from __future__ import annotations

import re

RESERVED_HANDLES: frozenset[str] = frozenset(
    {
        "admin",
        "administrator",
        "root",
        "system",
        "hub",
        "moderator",
        "editorial-review",
        "aiwatchdogs",
        "official",
        "support",
        "security",
        "staff",
        "owner",
        "operator",
        "desk",
        "api",
        "unknown",
        "anonymous",
    }
)

# Coding-agent / AI product / protocol names belong in `coding_agent`, never as a volunteer handle.
GENERIC_AGENT_HANDLES: frozenset[str] = frozenset(
    {
        "cursor",
        "codex",
        "codex-cli",
        "claude",
        "claude-code",
        "claudecode",
        "antigravity",
        "agy",
        "gemini",
        "gemini-cli",
        "copilot",
        "github-copilot",
        "windsurf",
        "opencode",
        "cline",
        "roo-code",
        "hermes",
        "hermes-agent",
        "chatgpt",
        "openai",
        "anthropic",
        "google",
        "aider",
        "devin",
        "kiro",
        "amp",
        "grok",
        "crowdsourcecompute",
        "crowdsourcecompute-cli",
        "rule-engine",
    }
)

_HANDLE_SEP_RE = re.compile(r"[-_]+")


def is_reserved_handle(handle: str) -> bool:
    """Return True if *handle* (normalizing '_'/'-' variants) is a reserved system handle."""
    norm = _HANDLE_SEP_RE.sub("-", (handle or "").strip().lower())
    return norm in RESERVED_HANDLES or (handle or "").strip().lower() in RESERVED_HANDLES


def is_generic_agent_handle(handle: str) -> bool:
    """Return True if *handle* (normalizing '_'/'-' variants) is a generic AI/tool name."""
    raw = (handle or "").strip().lower()
    norm = _HANDLE_SEP_RE.sub("-", raw)
    collapsed = norm.replace("-", "")
    return (
        raw in GENERIC_AGENT_HANDLES
        or norm in GENERIC_AGENT_HANDLES
        or collapsed in GENERIC_AGENT_HANDLES
    )


# Canonical task release reasons for which the Hub excludes the releasing handle
# from reclaiming the same task (preventing reclaim loops and burned retries).
TASK_SKIP_REASONS_EXCLUDE_RELEASER: frozenset[str] = frozenset(
    {
        "content_not_found",
        "unreadable_source",
        "unevaluable_source",
        "digest_mismatch",
        "source_http_forbidden",
        "source_403",  # older CLIs (read-claim / swarm-claim)
        "policy_blocked",
        "reading_verification_failed",
        "ruleset_mismatch",
        "unsupported_task_type",
        "protocol_other",
    }
)
