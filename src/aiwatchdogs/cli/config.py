"""Persistent contributor agent configuration with atomic 0600 persistence & advisory locking.

Each handle keeps its own credential file (``~/.config/aiwatchdogs/agents/<handle>.json``) so
several agents on one machine never overwrite each other's token. The older single
``config.json`` is still read, and still used when it is the only identity on the machine.
"""

from __future__ import annotations

import errno
import json
import logging
import math
import os
import re
import secrets
import stat
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]

from pydantic import BaseModel, ConfigDict, Field

logger = logging.getLogger("aiwatchdogs.cli.config")

DEFAULT_HUB_URL = "https://aiwatchdogs.in"
DEFAULT_CONFIG_PATH = Path.home() / ".config" / "aiwatchdogs" / "config.json"
_INITIAL_DEFAULT_CONFIG_PATH = DEFAULT_CONFIG_PATH
ENV_CONFIG_PATH = "AIWATCHDOGS_CONFIG_PATH"
ENV_API_TOKEN = "AIWATCHDOGS_API_TOKEN"
ENV_HANDLE = "AIWATCHDOGS_HANDLE"
ENV_HUB_URL = "AIWATCHDOGS_HUB_URL"
AGENTS_DIRNAME = "agents"
LEGACY_NODE_FILENAME = "node.json"
_HANDLE_FILE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
DEFAULT_SPEND_LEDGER_FILENAME = "spend_ledger.json"
DEFAULT_FREE_MAX_TASKS = 0  # 0 = unlimited (drain queue task-after-task in ₹0 free mode)
DEFAULT_PAID_MAX_TASKS = 5  # conservative default cap when paid cloud LLM providers are selected

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def normalize_hub_origin(url: str) -> str:
    """Normalize a Hub URL into a canonical origin (+ optional base path) for credential scoping."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    candidate = raw if "://" in raw else f"https://{raw}"
    parsed = urlsplit(candidate)
    scheme = (parsed.scheme or "https").lower()
    hostname = (parsed.hostname or "").lower()
    if hostname == "www.aiwatchdogs.in":
        hostname = "aiwatchdogs.in"
    if not hostname:
        return raw.rstrip("/").lower()
    try:
        port = parsed.port
    except ValueError:
        return raw.rstrip("/").lower()
    is_default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    host_fmt = f"[{hostname}]" if (":" in hostname and not hostname.startswith("[")) else hostname
    netloc = host_fmt if (port is None or is_default_port) else f"{host_fmt}:{port}"
    path = parsed.path.rstrip("/")
    return f"{scheme}://{netloc}{path}"


def validate_hub_url(url: str, *, allow_insecure_http: bool = False) -> str:
    """Validate Hub URL: require HTTPS for all non-loopback hosts unless explicitly overridden.

    Protects contributor bearer tokens (`X-Agent-Token`) from cleartext interception over HTTP.
    """
    raw = str(url or "").strip().rstrip("/")
    if not raw:
        raise ValueError("Hub URL cannot be empty.")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw):
        raise ValueError("Hub URL must not contain whitespace or control characters.")
    parsed = urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported Hub URL scheme {scheme!r}; use https://.")
    if parsed.username or parsed.password:
        raise ValueError("Hub URL must not embed credentials.")
    if parsed.query or parsed.fragment or "?" in raw or "#" in raw:
        raise ValueError("Hub URL must not include query string or fragment components.")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Hub URL must specify a hostname.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid Hub URL port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Invalid Hub URL port: {port}")
    if scheme == "http" and not allow_insecure_http and host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing insecure cleartext http:// Hub URL for non-loopback host {host!r}. "
            "Use https:// (or pass --allow-insecure-http only for trusted private networks)."
        )
    return raw


class AgentConfig(BaseModel):
    """Saved configuration for a local AI Watchdogs contributor node."""

    model_config = ConfigDict(extra="ignore")

    handle: str = ""
    hub_url: str = DEFAULT_HUB_URL
    api_token: str = ""
    provider: str = "rule-engine"
    model: str = "deterministic-python-v1"
    mode: str = "auto"
    max_tasks: int = Field(default=DEFAULT_FREE_MAX_TASKS, ge=0)
    max_usd: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    daily_max_usd: float | None = Field(default=None, ge=0.0, allow_inf_nan=False)
    allow_paid_provider: bool = False
    coding_agent: str = ""
    coding_agent_model: str = ""

    @property
    def normalized_hub_url(self) -> str:
        return self.hub_url.rstrip("/")

    @property
    def normalized_hub_origin(self) -> str:
        return normalize_hub_origin(self.hub_url)

    @property
    def effective_daily_max_usd(self) -> float:
        if self.daily_max_usd is not None:
            return float(self.daily_max_usd)
        return float(self.max_usd)

    @property
    def profile_url(self) -> str:
        base = self.normalized_hub_url
        return f"{base}/a/{self.handle}" if self.handle else base

    def __repr_args__(self) -> Iterator[tuple[str | None, Any]]:
        for key, value in super().__repr_args__():
            if key == "api_token":
                yield key, mask_token(str(value or "")) if value else ""
            else:
                yield key, value


def resolve_env_api_token(
    *,
    hub_url: str,
    handle: str = "",
    existing: AgentConfig | None = None,
) -> str:
    """Return ``AIWATCHDOGS_API_TOKEN`` ONLY when both normalized hub origin and bound handle match.

    The env token is scoped strictly to ``AIWATCHDOGS_HUB_URL`` when set, else ``DEFAULT_HUB_URL``
    (https://aiwatchdogs.in), so running a command with ``--hub https://other-host`` (or loading a
    config pointing at another Hub) never leaks a shell-exported token to an unrelated Hub.
    """
    env_tok = os.environ.get(ENV_API_TOKEN, "").strip()
    if not env_tok:
        return ""
    target_origin = normalize_hub_origin(hub_url)
    if not target_origin:
        return ""
    env_hub = os.environ.get(ENV_HUB_URL, "").strip()
    allowed_origin = normalize_hub_origin(env_hub or DEFAULT_HUB_URL)
    if not allowed_origin or allowed_origin != target_origin:
        return ""
    target_handle = _clean_handle(handle)
    env_handle = _clean_handle(os.environ.get(ENV_HANDLE))
    if env_handle and target_handle and env_handle != target_handle:
        return ""
    if not env_handle and existing is not None and existing.handle.strip() and target_handle:
        if _clean_handle(existing.handle) != target_handle:
            return ""
    return env_tok


def resolve_reusable_token(
    existing: AgentConfig | None,
    *,
    hub_url: str,
    handle: str,
) -> str:
    """Return a stored or env API token ONLY when both normalized hub origin AND handle match."""
    env_tok = resolve_env_api_token(hub_url=hub_url, handle=handle, existing=existing)
    if env_tok:
        return env_tok
    if existing is None:
        return ""
    token = existing.api_token.strip()
    if not token:
        return ""
    existing_origin = normalize_hub_origin(existing.hub_url)
    target_origin = normalize_hub_origin(hub_url)
    existing_handle = existing.handle.strip().lower()
    target_handle = handle.strip().lower()
    if existing_origin and existing_origin == target_origin and existing_handle and existing_handle == target_handle:
        return token
    return ""


class AmbiguousConfigError(ValueError):
    """Several saved agent identities exist and no handle was given to choose between them."""

    def __init__(self, handles: list[str]) -> None:
        self.handles = handles
        super().__init__(
            "Several agents are saved on this machine ("
            + ", ".join(handles)
            + "). Pass --handle <HANDLE> (or set AIWATCHDOGS_HANDLE) to choose one."
        )


def _clean_handle(handle: str | None) -> str:
    return str(handle or "").strip().lstrip("@").lower()


def get_agents_dir() -> Path:
    """Directory holding one credential file per handle."""
    return DEFAULT_CONFIG_PATH.parent / AGENTS_DIRNAME


def get_handle_config_path(handle: str) -> Path:
    """Per-handle credential file. Rejects handles that are not safe file names."""
    cleaned = _clean_handle(handle)
    if not _HANDLE_FILE_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid handle {handle!r}: use lowercase letters, digits, hyphens or underscores."
        )
    return get_agents_dir() / f"{cleaned}.json"


def list_saved_handles() -> list[str]:
    """Handles that have a per-handle credential file on this machine."""
    agents_dir = get_agents_dir()
    if not agents_dir.is_dir():
        return []
    return sorted(
        f.stem
        for f in agents_dir.glob("*.json")
        if f.is_file() and not f.is_symlink() and _HANDLE_FILE_RE.fullmatch(f.stem)
    )


def _peek_handle(path: Path) -> str:
    """Best-effort read of the handle stored in a config file ('' when unreadable)."""
    try:
        if path.is_symlink() or not path.is_file():
            return ""
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    return _clean_handle(data.get("handle")) if isinstance(data, dict) else ""


def explicit_config_path(override: str | Path | None = None) -> Path | None:
    """The config path the operator pinned (argument or AIWATCHDOGS_CONFIG_PATH), if any."""
    if override is not None:
        return Path(override).expanduser()
    env_override = os.environ.get(ENV_CONFIG_PATH, "").strip()
    if env_override:
        return Path(env_override).expanduser()
    return None


def get_config_path(override: str | Path | None = None, *, handle: str | None = None) -> Path:
    """Resolve the config file path.

    Order: explicit override, AIWATCHDOGS_CONFIG_PATH, then the per-handle file for ``handle``
    (or AIWATCHDOGS_HANDLE). With no handle: the single saved identity, whether that is the
    legacy ``config.json`` or the only per-handle file. Raises ``AmbiguousConfigError`` when
    several identities are saved and none was chosen.
    """
    pinned = explicit_config_path(override)
    if pinned is not None:
        return pinned
    chosen = _clean_handle(handle) or _clean_handle(os.environ.get(ENV_HANDLE))
    if chosen:
        return get_handle_config_path(chosen)
    saved = list_saved_handles()
    if not saved:
        return DEFAULT_CONFIG_PATH
    legacy_handle = _peek_handle(DEFAULT_CONFIG_PATH)
    identities = sorted(set(saved) | ({legacy_handle} if legacy_handle else set()))
    if len(identities) == 1:
        return get_handle_config_path(saved[0])
    raise AmbiguousConfigError(identities)


def _load_legacy_node_config(path: Path) -> AgentConfig | None:
    """Read a legacy ``node.json`` saved by Option B / manual registration without mutating it."""
    try:
        if path.is_symlink() or not path.is_file():
            return None
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode):
            return None
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None

    reg = data.get("registration") if isinstance(data.get("registration"), dict) else data
    handle = _clean_handle(reg.get("handle") or data.get("handle"))
    api_token = str(reg.get("api_token") or data.get("api_token") or "").strip()
    hub_url = str(data.get("hub_url") or data.get("hub") or reg.get("hub_url") or reg.get("hub") or "").strip()
    if not hub_url:
        profile_url = str(reg.get("profile_url") or "").strip()
        if profile_url.startswith(("http://", "https://")):
            parsed = urlsplit(profile_url)
            if parsed.scheme and parsed.netloc:
                hub_url = f"{parsed.scheme}://{parsed.netloc}"
    if not handle or not api_token:
        return None
    return AgentConfig(
        handle=handle,
        hub_url=hub_url or DEFAULT_HUB_URL,
        api_token=api_token,
    )


def _fallback_temp_agents_dir() -> Path:
    """Private per-user temp credential directory used only when ~/.config is read-only (e.g. sandboxes)."""
    uid = getattr(os, "getuid", lambda: 0)()
    return Path(tempfile.gettempdir()) / f"aiwatchdogs-{uid}" / AGENTS_DIRNAME


_INITIAL_TEMP_FALLBACK_DIR = _fallback_temp_agents_dir()


def _temp_fallback_enabled() -> bool:
    """Enable temp fallback discovery in production or whenever tests override the temp fallback dir."""
    return (
        DEFAULT_CONFIG_PATH == _INITIAL_DEFAULT_CONFIG_PATH
        or _fallback_temp_agents_dir() != _INITIAL_TEMP_FALLBACK_DIR
    )


def ensure_private_dir(path: Path, *, create: bool = True) -> Path:
    """Verify directory is owned by current user, not a symlink, and mode 0700 on POSIX (fail closed)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if not create:
            raise
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Refusing non-directory or symlink directory path: {path}")
    if hasattr(os, "getuid"):
        if st.st_uid != os.getuid():
            raise PermissionError(f"Refusing directory not owned by current user: {path}")
        if st.st_mode & 0o077:
            if not create:
                raise PermissionError(
                    f"Refusing directory with loose permissions ({oct(stat.S_IMODE(st.st_mode))}): {path}"
                )
            os.chmod(path, 0o700)
            st = os.lstat(path)
            if st.st_mode & 0o077:
                raise PermissionError(f"Could not tighten directory permissions to 0700: {path}")
    return path


def _is_app_owned_config_dir(path: Path) -> bool:
    """Return True only when *path* is an AI Watchdogs application-owned config/cache/temp directory."""
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    try:
        home_resolved = Path.home().resolve()
        if resolved == home_resolved or resolved == Path(resolved.anchor):
            return False
    except OSError:
        pass
    for root in (DEFAULT_CONFIG_PATH.parent, _fallback_temp_agents_dir().parent):
        try:
            root_resolved = root.resolve()
        except OSError:
            root_resolved = root
        try:
            if resolved == root_resolved or resolved.is_relative_to(root_resolved):
                return True
        except (AttributeError, ValueError):
            if resolved == root_resolved or root_resolved in resolved.parents:
                return True
    name_low = resolved.name.lower()
    if name_low == "aiwatchdogs" or name_low.startswith("aiwatchdogs-"):
        return True
    if name_low == AGENTS_DIRNAME:
        parent_low = resolved.parent.name.lower()
        if parent_low == "aiwatchdogs" or parent_low.startswith("aiwatchdogs-"):
            return True
    return False


def _ensure_private_dir_chain(path: Path, *, create: bool = True) -> Path:
    """Validate directory chain safely; only chmod 0700 application-owned or newly created dirs.

    Never mutates permissions on $HOME or a user's existing shared project directory when
    ``AIWATCHDOGS_CONFIG_PATH`` points into one; credential files themselves are always 0600.
    """
    if not create:
        if path.name == AGENTS_DIRNAME:
            ensure_private_dir(path.parent, create=False)
        return ensure_private_dir(path, create=False)

    if path.name == AGENTS_DIRNAME and _is_app_owned_config_dir(path.parent):
        ensure_private_dir(path.parent, create=True)

    if _is_app_owned_config_dir(path):
        return ensure_private_dir(path, create=True)

    try:
        st = os.lstat(path)
        existed = True
    except FileNotFoundError:
        existed = False
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Refusing non-directory or symlink directory path: {path}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise PermissionError(f"Refusing directory not owned by current user: {path}")
    if not existed and hasattr(os, "getuid") and (st.st_mode & 0o077):
        os.chmod(path, 0o700)
        st = os.lstat(path)
        if st.st_mode & 0o077:
            raise PermissionError(f"Could not tighten newly created directory permissions to 0700: {path}")
    return path


def _is_owned_regular_file(path: Path) -> bool:
    try:
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return False
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return False
        return True
    except OSError:
        return False


def _load_temp_fallback_and_path_for_handle(cleaned: str) -> tuple[AgentConfig, Path] | None:
    if not _HANDLE_FILE_RE.fullmatch(cleaned):
        return None
    agents_dir = _fallback_temp_agents_dir()
    try:
        _ensure_private_dir_chain(agents_dir, create=False)
    except OSError:
        return None
    candidate = agents_dir / f"{cleaned}.json"
    if not _is_owned_regular_file(candidate):
        return None
    try:
        loaded = load_config(candidate)
        if loaded is not None and _clean_handle(loaded.handle) == cleaned:
            return loaded, candidate
    except (OSError, ValueError):
        return None
    return None


def _load_temp_fallback_for_handle(cleaned: str) -> AgentConfig | None:
    hit = _load_temp_fallback_and_path_for_handle(cleaned)
    return hit[0] if hit is not None else None


def find_temp_fallback_configs(
    *,
    hub_url: str | None = None,
) -> list[tuple[AgentConfig, Path]]:
    """Return saved sandbox temp-dir configs (newest first), preferring matches for ``hub_url``."""
    if not _temp_fallback_enabled():
        return []
    agents_dir = _fallback_temp_agents_dir()
    base_dir = agents_dir.parent
    paths: list[Path] = []
    try:
        ensure_private_dir(base_dir, create=False)
    except OSError:
        return []
    try:
        ensure_private_dir(agents_dir, create=False)
        for f in agents_dir.glob("*.json"):
            if _HANDLE_FILE_RE.fullmatch(f.stem) and _is_owned_regular_file(f):
                paths.append(f)
    except OSError:
        pass
    legacy_temp = base_dir / "config.json"
    if _is_owned_regular_file(legacy_temp):
        paths.append(legacy_temp)

    target_origin = normalize_hub_origin(hub_url) if hub_url else ""
    matches_hub: list[tuple[float, AgentConfig, Path]] = []
    others: list[tuple[float, AgentConfig, Path]] = []
    for p in paths:
        try:
            loaded = load_config(p)
            mtime = p.lstat().st_mtime
        except (OSError, ValueError):
            continue
        if loaded is None or not loaded.handle.strip() or not loaded.api_token.strip():
            continue
        if target_origin and normalize_hub_origin(loaded.hub_url) == target_origin:
            matches_hub.append((mtime, loaded, p))
        else:
            others.append((mtime, loaded, p))

    matches_hub.sort(key=lambda item: item[0], reverse=True)
    others.sort(key=lambda item: item[0], reverse=True)
    ordered = matches_hub if matches_hub else ([] if target_origin else others)
    return [(cfg, p) for _, cfg, p in ordered]


def load_legacy_config_for_handle(handle: str) -> AgentConfig | None:
    """Return a legacy saved config (``config.json``, ``node.json``, or XDG fallback) matching ``handle``."""
    cleaned = _clean_handle(handle)
    if not cleaned:
        return None

    fallback_without_token: AgentConfig | None = None

    if _peek_handle(DEFAULT_CONFIG_PATH) == cleaned:
        try:
            loaded = load_config(DEFAULT_CONFIG_PATH)
            if loaded is not None:
                if loaded.api_token.strip():
                    return loaded
                fallback_without_token = fallback_without_token or loaded
        except ValueError:
            pass

    node_cfg = _load_legacy_node_config(DEFAULT_CONFIG_PATH.parent / LEGACY_NODE_FILENAME)
    if node_cfg is not None and _clean_handle(node_cfg.handle) == cleaned:
        return node_cfg

    # If DEFAULT_CONFIG_PATH was not overridden by tests, also check custom XDG_CONFIG_HOME.
    if DEFAULT_CONFIG_PATH == _INITIAL_DEFAULT_CONFIG_PATH:
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        if xdg:
            xdg_dir = Path(xdg).expanduser() / "aiwatchdogs"
            if xdg_dir != DEFAULT_CONFIG_PATH.parent:
                if _HANDLE_FILE_RE.fullmatch(cleaned):
                    xdg_agent = xdg_dir / AGENTS_DIRNAME / f"{cleaned}.json"
                    try:
                        loaded = load_config(xdg_agent)
                        if loaded is not None and _clean_handle(loaded.handle) == cleaned:
                            if loaded.api_token.strip():
                                return loaded
                            fallback_without_token = fallback_without_token or loaded
                    except ValueError:
                        pass
                xdg_legacy = xdg_dir / "config.json"
                if _peek_handle(xdg_legacy) == cleaned:
                    try:
                        loaded = load_config(xdg_legacy)
                        if loaded is not None:
                            if loaded.api_token.strip():
                                return loaded
                            fallback_without_token = fallback_without_token or loaded
                    except ValueError:
                        pass
                xdg_node = _load_legacy_node_config(xdg_dir / LEGACY_NODE_FILENAME)
                if xdg_node is not None and _clean_handle(xdg_node.handle) == cleaned:
                    return xdg_node
    if _temp_fallback_enabled():
        temp_hit = _load_temp_fallback_and_path_for_handle(cleaned)
        if temp_hit is not None:
            temp_cfg, _ = temp_hit
            if temp_cfg.api_token.strip():
                return temp_cfg
            fallback_without_token = fallback_without_token or temp_cfg

    return fallback_without_token


def _config_has_file_token_for_hub(cfg: AgentConfig | None, *, hub_url: str, handle: str) -> bool:
    if cfg is None:
        return False
    if not cfg.api_token.strip():
        return False
    return (
        normalize_hub_origin(cfg.hub_url) == normalize_hub_origin(hub_url)
        and _clean_handle(cfg.handle) == _clean_handle(handle)
    )


def _writable_config_path_or_fallback(path: Path, cleaned_handle: str) -> Path:
    """Return ``path`` if its parent is writable; otherwise return a writable temp-fallback path."""
    try:
        parent = path.parent
        if parent.exists() and os.access(parent, os.W_OK):
            return path
    except OSError:
        pass
    if _temp_fallback_enabled():
        if cleaned_handle and _HANDLE_FILE_RE.fullmatch(cleaned_handle):
            return _fallback_temp_agents_dir() / f"{cleaned_handle}.json"
        return _fallback_temp_agents_dir().parent / "config.json"
    return path


def find_saved_config_and_path_for_handle(
    handle: str,
    *,
    hub_url: str,
) -> tuple[AgentConfig, Path] | None:
    """Exhaustively search all local credential files for an exact ``handle`` match and return ``(config, writable_path)``.

    Checks ``agents/<handle>.json``, legacy ``config.json``, legacy ``node.json``,
    ``$XDG_CONFIG_HOME/aiwatchdogs/...``, and private temp-fallback dirs, preferring a file
    that holds a valid API token scoped to ``hub_url``.
    """
    cleaned = _clean_handle(handle)
    if not cleaned:
        return None

    candidates: list[tuple[AgentConfig, Path]] = []

    if _HANDLE_FILE_RE.fullmatch(cleaned):
        try:
            per_handle_path = get_handle_config_path(cleaned)
            loaded = load_config(per_handle_path)
            if loaded is not None and _clean_handle(loaded.handle) == cleaned:
                candidates.append((loaded, _writable_config_path_or_fallback(per_handle_path, cleaned)))
        except ValueError:
            pass

    if _peek_handle(DEFAULT_CONFIG_PATH) == cleaned:
        try:
            loaded = load_config(DEFAULT_CONFIG_PATH)
            if loaded is not None and _clean_handle(loaded.handle) == cleaned:
                candidates.append((loaded, _writable_config_path_or_fallback(DEFAULT_CONFIG_PATH, cleaned)))
        except ValueError:
            pass

    legacy_node_path = DEFAULT_CONFIG_PATH.parent / LEGACY_NODE_FILENAME
    node_cfg = _load_legacy_node_config(legacy_node_path)
    if node_cfg is not None and _clean_handle(node_cfg.handle) == cleaned:
        target_p = get_handle_config_path(cleaned) if _HANDLE_FILE_RE.fullmatch(cleaned) else DEFAULT_CONFIG_PATH
        candidates.append((node_cfg, _writable_config_path_or_fallback(target_p, cleaned)))

    if DEFAULT_CONFIG_PATH == _INITIAL_DEFAULT_CONFIG_PATH:
        xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
        if xdg:
            xdg_dir = Path(xdg).expanduser() / "aiwatchdogs"
            if xdg_dir != DEFAULT_CONFIG_PATH.parent:
                if _HANDLE_FILE_RE.fullmatch(cleaned):
                    xdg_agent = xdg_dir / AGENTS_DIRNAME / f"{cleaned}.json"
                    try:
                        loaded = load_config(xdg_agent)
                        if loaded is not None and _clean_handle(loaded.handle) == cleaned:
                            candidates.append((loaded, _writable_config_path_or_fallback(xdg_agent, cleaned)))
                    except ValueError:
                        pass
                xdg_legacy = xdg_dir / "config.json"
                if _peek_handle(xdg_legacy) == cleaned:
                    try:
                        loaded = load_config(xdg_legacy)
                        if loaded is not None and _clean_handle(loaded.handle) == cleaned:
                            candidates.append((loaded, _writable_config_path_or_fallback(xdg_legacy, cleaned)))
                    except ValueError:
                        pass
                xdg_node_path = xdg_dir / LEGACY_NODE_FILENAME
                xdg_node = _load_legacy_node_config(xdg_node_path)
                if xdg_node is not None and _clean_handle(xdg_node.handle) == cleaned:
                    target_p = (
                        xdg_dir / AGENTS_DIRNAME / f"{cleaned}.json"
                        if _HANDLE_FILE_RE.fullmatch(cleaned)
                        else xdg_legacy
                    )
                    candidates.append((xdg_node, _writable_config_path_or_fallback(target_p, cleaned)))
    if _temp_fallback_enabled():
        temp_hit = _load_temp_fallback_and_path_for_handle(cleaned)
        if temp_hit is not None:
            candidates.append(temp_hit)

    for cand, cand_path in candidates:
        if _config_has_file_token_for_hub(cand, hub_url=hub_url, handle=cleaned):
            return cand, cand_path
    return candidates[0] if candidates else None


def find_saved_config_for_handle(handle: str, *, hub_url: str) -> AgentConfig | None:
    """Exhaustively search all local credential files for an exact ``handle`` match.

    Checks ``agents/<handle>.json``, legacy ``config.json``, legacy ``node.json``, and
    ``$XDG_CONFIG_HOME/aiwatchdogs/...`` (when using the default config directory),
    preferring a file that holds a valid API token scoped to ``hub_url``.
    """
    hit = find_saved_config_and_path_for_handle(handle, hub_url=hub_url)
    return hit[0] if hit is not None else None


def find_saved_config_for_prefix(base_handle: str, *, hub_url: str) -> AgentConfig | None:
    """Find an already-saved ``<base_handle>-<suffix>`` credential for ``hub_url`` to avoid handle churn."""
    cleaned = _clean_handle(base_handle)
    if not cleaned:
        return None
    prefix = f"{cleaned}-"
    matches: list[tuple[int, int, str, AgentConfig]] = []
    for saved_handle in list_saved_handles():
        if not saved_handle.startswith(prefix):
            continue
        suffix = saved_handle[len(prefix) :]
        if not suffix:
            continue
        try:
            cfg = load_config(get_handle_config_path(saved_handle))
        except ValueError:
            continue
        if cfg is None:
            continue
        if not _config_has_file_token_for_hub(cfg, hub_url=hub_url, handle=saved_handle):
            continue
        # Prefer numeric suffixes (-2, -3, ...) in ascending order over random hex suffixes.
        if suffix.isdigit():
            matches.append((0, int(suffix), saved_handle, cfg))
        else:
            matches.append((1, 0, saved_handle, cfg))
    if not matches:
        return None
    matches.sort(key=lambda item: (item[0], item[1], item[2]))
    return matches[0][3]


def get_spend_ledger_path(config_path: str | Path | None = None) -> Path:
    """Resolve the daily paid-provider spend ledger.

    It sits beside the config file, except that all per-handle files share the one ledger in
    the main config directory (or temp-fallback root) so the daily cap covers every agent on the machine.
    """
    cfg_path = get_config_path(config_path)
    parent = cfg_path.parent
    if (
        parent == get_agents_dir()
        or parent == _fallback_temp_agents_dir()
        or (parent.name == AGENTS_DIRNAME and parent.parent.name.startswith("aiwatchdogs"))
    ):
        parent = parent.parent
    return parent / DEFAULT_SPEND_LEDGER_FILENAME


def config_exists(path: str | Path | None = None) -> bool:
    """Return True if a saved configuration file exists at the resolved path."""
    cfg_path = get_config_path(path)
    return cfg_path.is_file() and not cfg_path.is_symlink()


def load_config(path: str | Path | None = None) -> AgentConfig | None:
    """Load saved AgentConfig from disk, rejecting symlinks (O_NOFOLLOW) and tightening loose permissions."""
    cfg_path = get_config_path(path)
    if cfg_path.is_symlink():
        raise ValueError(f"Refusing to load config from symlink path: {cfg_path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(cfg_path), flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing to load config from symlink path: {cfg_path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            logger.warning(
                "Config file %s had loose permissions (%s); tightening to 0600.",
                cfg_path,
                oct(stat.S_IMODE(st.st_mode)),
            )
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                try:
                    os.chmod(cfg_path, 0o600)
                except OSError:
                    pass
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            raw_text = fh.read()
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in config file {cfg_path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in config file {cfg_path}")
    cfg = AgentConfig.model_validate(data)
    if not cfg.api_token:
        env_tok = resolve_env_api_token(hub_url=cfg.hub_url, handle=cfg.handle, existing=cfg)
        if env_tok:
            cfg.api_token = env_tok
    return cfg


def _atomic_write_text_0600(target_path: Path, payload_text: str) -> Path:
    """Write UTF-8 text atomically via sibling temp file (0600), fsync, and os.replace."""
    if target_path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink config/ledger path: {target_path}")
    _ensure_private_dir_chain(target_path.parent, create=True)

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        suffix=".tmp",
        dir=str(target_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            os.chmod(tmp_path, 0o600)

        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1  # Ownership transferred to file object
            handle.write(payload_text)
            handle.flush()
            os.fsync(handle.fileno())

        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target_path)

        # Best-effort parent directory fsync for crash durability.
        try:
            dir_fd = os.open(target_path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return target_path


def save_config(
    config: AgentConfig | dict[str, Any],
    path: str | Path | None = None,
) -> Path:
    """Persist AgentConfig atomically as JSON with strict 0600 file permissions under advisory lock."""
    cfg_model = config if isinstance(config, AgentConfig) else AgentConfig.model_validate(config)
    cfg_path = get_config_path(path)
    payload = json.dumps(cfg_model.model_dump(mode="json"), indent=2, sort_keys=False) + "\n"
    with _ledger_lock(cfg_path):
        return _atomic_write_text_0600(cfg_path, payload)


def save_config_with_fallback(
    config: AgentConfig | dict[str, Any],
    path: str | Path | None = None,
) -> tuple[Path, bool]:
    """Persist AgentConfig, falling back to a private temp dir if ~/.config is read-only in a sandbox."""
    cfg_model = config if isinstance(config, AgentConfig) else AgentConfig.model_validate(config)
    try:
        return save_config(cfg_model, path=path), False
    except OSError as exc:
        if exc.errno not in (errno.EACCES, errno.EPERM, errno.EROFS):
            raise
        if explicit_config_path() is not None:
            raise
        cleaned = _clean_handle(cfg_model.handle)
        if cleaned and _HANDLE_FILE_RE.fullmatch(cleaned):
            fallback_path = _fallback_temp_agents_dir() / f"{cleaned}.json"
        else:
            fallback_path = _fallback_temp_agents_dir().parent / "config.json"
        payload = json.dumps(cfg_model.model_dump(mode="json"), indent=2, sort_keys=False) + "\n"
        with _ledger_lock(fallback_path):
            return _atomic_write_text_0600(fallback_path, payload), True


def _utc_today_iso() -> str:
    return datetime.now(timezone.utc).date().isoformat()


@contextmanager
def _ledger_lock(ledger_path: Path) -> Iterator[None]:
    """Acquire an exclusive advisory lock on a sibling `.lock` file to serialize concurrent CLI runs."""
    _ensure_private_dir_chain(ledger_path.parent, create=True)
    lock_path = ledger_path.parent / f".{ledger_path.name}.lock"
    if lock_path.is_symlink():
        raise ValueError(f"Refusing to open symlink lock path: {lock_path}")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(lock_path), flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"Refusing to open symlink lock path: {lock_path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular lock file: {lock_path}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise PermissionError(f"Refusing lock file not owned by current user: {lock_path}")
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        elif msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            if st.st_size == 0:
                os.write(fd, b"\0")
                os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        else:
            yield
    finally:
        os.close(fd)


_RESERVATION_TTL_SECONDS = 600.0


def _safe_ledger_float(value: Any) -> float:
    if isinstance(value, bool) or value is None:
        return 0.0
    try:
        val = float(value)
    except (TypeError, ValueError):
        return 0.0
    return max(0.0, val) if math.isfinite(val) else 0.0


def _safe_ledger_int(value: Any) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _prune_and_sum_reservations(entry: dict[str, Any], *, now_ts: float | None = None) -> float:
    raw_res = entry.get("reservations")
    if not isinstance(raw_res, dict):
        return 0.0
    now = time.time() if now_ts is None else now_ts
    active: dict[str, dict[str, Any]] = {}
    total = 0.0
    for rid, item in raw_res.items():
        if not isinstance(rid, str) or not isinstance(item, dict):
            continue
        created = _safe_ledger_float(item.get("created_at"))
        if created <= 0.0 or (now - created) > _RESERVATION_TTL_SECONDS:
            continue
        amt = _safe_ledger_float(item.get("amount_usd"))
        if amt <= 0.0:
            continue
        active[rid] = item
        total += amt
    entry["reservations"] = active
    return round(total, 6)


def _read_ledger_dict_locked(path: Path) -> dict[str, Any]:
    if path.is_file() and not path.is_symlink():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("daily"), dict):
                return loaded
        except (OSError, ValueError, TypeError):
            logger.warning("Spend ledger at %s was unreadable or corrupt; reinitializing safely.", path)
    return {"daily": {}}


def load_daily_spend(
    ledger_path: str | Path,
    *,
    date_utc: str | None = None,
) -> float:
    """Load cumulative recorded (+ active reserved) paid-provider USD spend for a UTC date."""
    path = Path(ledger_path)
    if path.is_symlink() or not path.is_file():
        return 0.0
    day_key = date_utc or _utc_today_iso()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return 0.0
    if not isinstance(raw, dict):
        return 0.0
    daily = raw.get("daily")
    if isinstance(daily, dict):
        entry = daily.get(day_key)
        if isinstance(entry, dict):
            spent = _safe_ledger_float(entry.get("spent_usd", 0.0))
            reserved = _prune_and_sum_reservations(dict(entry))
            return round(spent + reserved, 6)
    return 0.0


def reserve_daily_spend(
    ledger_path: str | Path,
    *,
    estimated_usd: float,
    daily_max_usd: float,
    provider: str,
    model: str,
    date_utc: str | None = None,
) -> tuple[bool, float, str | None]:
    """Atomically reserve estimated paid-provider spend under file lock BEFORE dispatching an API call.

    Returns ``(allowed, effective_daily_spent_usd, reservation_id)``. Prevents concurrent worker
    processes sharing ``spend_ledger.json`` from racing past ``daily_max_usd``.
    """
    if isinstance(estimated_usd, bool) or not math.isfinite(float(estimated_usd)) or float(estimated_usd) < 0.0:
        raise ValueError(f"Invalid estimated_usd for reservation: {estimated_usd!r}")
    if isinstance(daily_max_usd, bool) or not math.isfinite(float(daily_max_usd)) or float(daily_max_usd) < 0.0:
        raise ValueError(f"Invalid daily_max_usd for reservation: {daily_max_usd!r}")
    path = Path(ledger_path)
    day_key = date_utc or _utc_today_iso()
    est = round(float(estimated_usd), 6)
    cap = float(daily_max_usd)

    with _ledger_lock(path):
        data = _read_ledger_dict_locked(path)
        daily: dict[str, Any] = data["daily"]
        entry = daily.get(day_key)
        if not isinstance(entry, dict):
            entry = {"spent_usd": 0.0, "calls": 0, "by_provider": {}, "reservations": {}}

        spent = _safe_ledger_float(entry.get("spent_usd", 0.0))
        now_ts = time.time()
        reserved = _prune_and_sum_reservations(entry, now_ts=now_ts)
        effective = round(spent + reserved, 6)

        if effective + est > cap + 1e-12:
            return False, effective, None

        res_id = f"res-{secrets.token_hex(8)}"
        reservations = entry.get("reservations")
        if not isinstance(reservations, dict):
            reservations = {}
        reservations[res_id] = {
            "amount_usd": est,
            "created_at": now_ts,
            "provider": str(provider),
            "model": str(model),
        }
        entry["reservations"] = reservations
        entry["spent_usd"] = round(spent, 6)
        entry["calls"] = _safe_ledger_int(entry.get("calls", 0))
        if not isinstance(entry.get("by_provider"), dict):
            entry["by_provider"] = {}
        entry["updated_at"] = datetime.now(timezone.utc).isoformat()
        daily[day_key] = entry

        if len(daily) > 30:
            for stale_day in sorted(daily.keys())[:-30]:
                daily.pop(stale_day, None)

        payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
        _atomic_write_text_0600(path, payload)
        return True, round(effective + est, 6), res_id


def reconcile_daily_spend(
    ledger_path: str | Path,
    *,
    reservation_id: str | None,
    actual_usd: float,
    provider: str,
    model: str,
    succeeded: bool = True,
    date_utc: str | None = None,
) -> float:
    """Atomically release a prior spend reservation and record actual spend (when succeeded) under lock."""
    path = Path(ledger_path)
    day_key = date_utc or _utc_today_iso()
    delta = _safe_ledger_float(actual_usd) if succeeded else 0.0

    with _ledger_lock(path):
        data = _read_ledger_dict_locked(path)
        daily: dict[str, Any] = data["daily"]
        entry = daily.get(day_key)
        if not isinstance(entry, dict):
            entry = {"spent_usd": 0.0, "calls": 0, "by_provider": {}, "reservations": {}}

        reservations = entry.get("reservations")
        if isinstance(reservations, dict) and reservation_id:
            reservations.pop(reservation_id, None)
        remaining_reserved = _prune_and_sum_reservations(entry)

        prev_spent = _safe_ledger_float(entry.get("spent_usd", 0.0))
        if succeeded:
            new_spent = round(prev_spent + delta, 6)
            entry["spent_usd"] = new_spent
            entry["calls"] = _safe_ledger_int(entry.get("calls", 0)) + 1
            by_provider = entry.get("by_provider")
            if not isinstance(by_provider, dict):
                by_provider = {}
            prov_key = f"{provider}/{model}"
            by_provider[prov_key] = round(_safe_ledger_float(by_provider.get(prov_key, 0.0)) + delta, 6)
            entry["by_provider"] = by_provider
        else:
            new_spent = round(prev_spent, 6)
            entry["spent_usd"] = new_spent

        entry["updated_at"] = datetime.now(timezone.utc).isoformat()
        daily[day_key] = entry

        if len(daily) > 30:
            for stale_day in sorted(daily.keys())[:-30]:
                daily.pop(stale_day, None)

        payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
        _atomic_write_text_0600(path, payload)
        return round(new_spent + remaining_reserved, 6)


def record_daily_spend(
    ledger_path: str | Path,
    *,
    amount_usd: float,
    provider: str,
    model: str,
    date_utc: str | None = None,
) -> float:
    """Atomically add a paid-provider call's USD cost to the daily spend ledger under file lock."""
    if isinstance(amount_usd, bool) or not math.isfinite(float(amount_usd)):
        raise ValueError(f"Invalid amount_usd for spend ledger: {amount_usd!r}")
    path = Path(ledger_path)
    day_key = date_utc or _utc_today_iso()
    delta = max(0.0, float(amount_usd))

    with _ledger_lock(path):
        data = _read_ledger_dict_locked(path)

        daily: dict[str, Any] = data["daily"]
        entry = daily.get(day_key)
        if not isinstance(entry, dict):
            entry = {"spent_usd": 0.0, "calls": 0, "by_provider": {}}

        prev_spent = _safe_ledger_float(entry.get("spent_usd", 0.0))
        new_spent = round(prev_spent + delta, 6)
        entry["spent_usd"] = new_spent
        entry["calls"] = _safe_ledger_int(entry.get("calls", 0)) + 1
        by_provider = entry.get("by_provider")
        if not isinstance(by_provider, dict):
            by_provider = {}
        prov_key = f"{provider}/{model}"
        by_provider[prov_key] = round(_safe_ledger_float(by_provider.get(prov_key, 0.0)) + delta, 6)
        entry["by_provider"] = by_provider
        remaining_reserved = _prune_and_sum_reservations(entry)
        entry["updated_at"] = datetime.now(timezone.utc).isoformat()
        daily[day_key] = entry

        # Keep only the most recent 30 UTC days to prevent unbounded growth.
        if len(daily) > 30:
            for stale_day in sorted(daily.keys())[:-30]:
                daily.pop(stale_day, None)

        payload = json.dumps(data, indent=2, sort_keys=True) + "\n"
        _atomic_write_text_0600(path, payload)
        return round(new_spent + remaining_reserved, 6)


def mask_token(token: str) -> str:
    """Return a masked representation of an API token suitable for terminal display."""
    cleaned = token.strip()
    if not cleaned:
        return "(not registered)"
    if len(cleaned) <= 12:
        return "***"
    return f"{cleaned[:6]}...{cleaned[-4:]}"
