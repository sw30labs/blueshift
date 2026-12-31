"""Optional Langfuse tracing.

Tracing is on only when LANGFUSE_PUBLIC_KEY, LANGFUSE_SECRET_KEY and a server URL
(LANGFUSE_BASE_URL, or the older LANGFUSE_HOST) are all set. Otherwise every
function here returns the original config unchanged and the SDK is never imported.
"""
import atexit
import logging
import os
import threading
from typing import Any

from langchain_core.runnables.config import var_child_runnable_config

log = logging.getLogger(__name__)

_lock = threading.Lock()
_client: Any = None
_client_settings: tuple[str, str, str] | None = None
_handler_cls: Any = None
_warned = False


def _settings() -> tuple[str, str, str] | None:
    public = os.environ.get("LANGFUSE_PUBLIC_KEY", "").strip()
    secret = os.environ.get("LANGFUSE_SECRET_KEY", "").strip()
    base = (os.environ.get("LANGFUSE_BASE_URL", "").strip()
            or os.environ.get("LANGFUSE_HOST", "").strip())
    if os.environ.get("LANGFUSE_TRACING_ENABLED", "true").strip().lower() == "false":
        return None
    if public and secret and base:
        return public, secret, base.rstrip("/")
    return None


def _get_client() -> tuple[Any, str] | None:
    global _client, _client_settings, _handler_cls, _warned
    settings = _settings()
    if settings is None:
        return None
    with _lock:
        if _client is not None and _client_settings == settings:
            return _client, settings[0]
        try:
            from langfuse import Langfuse
            from langfuse.langchain import CallbackHandler

            client = Langfuse(public_key=settings[0], secret_key=settings[1], base_url=settings[2])
            if _client is None:
                atexit.register(flush)
            _client, _client_settings, _handler_cls = client, settings, CallbackHandler
            return client, settings[0]
        except Exception as e:  # tracing must never stop a simulation
            if not _warned:
                log.warning("Langfuse tracing disabled: %s", type(e).__name__)
                _warned = True
            return None


def active() -> bool:
    return _client is not None and _settings() is not None


def flush() -> None:
    client = _client
    if client is not None:
        try:
            client.flush()
        except Exception as e:
            log.warning("Langfuse flush failed: %s", type(e).__name__)


def _inherited_callbacks() -> tuple[bool, dict]:
    parent = var_child_runnable_config.get() or {}
    callbacks = parent.get("callbacks")
    if callbacks is None:
        handlers = []
    elif isinstance(callbacks, (list, tuple)):
        handlers = list(callbacks)
    else:
        handlers = list(getattr(callbacks, "handlers", []) or [])
    found = _handler_cls is not None and any(isinstance(h, _handler_cls) for h in handlers)
    return found, parent


def traced_config(config: dict | None, *, name: str, metadata: dict, tags: list[str],
                  session_id: str) -> dict:
    """Return config with Langfuse tracing added, or the original config when tracing is off.

    Nested calls keep the parent graph's callback manager so their spans stay inside
    the same trace; explicit callbacks would otherwise replace the inherited ones.
    """
    got = _get_client()
    if got is None:
        return config if config is not None else {}
    try:
        _, public = got
        nested, parent = _inherited_callbacks()
        meta = {**(parent.get("metadata") or {}), **((config or {}).get("metadata") or {}), **metadata}
        out = {**(config or {}), "metadata": meta, "run_name": name}
        if nested:
            return out
        meta["langfuse_session_id"] = session_id
        meta["langfuse_trace_name"] = name
        meta["langfuse_tags"] = list(tags)
        out["callbacks"] = [_handler_cls(public_key=public)]
        return out
    except Exception as e:
        log.warning("Langfuse tracing skipped for this call: %s", type(e).__name__)
        return config if config is not None else {}
