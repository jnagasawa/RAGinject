"""Helpers shared by the framework integrations."""

import os
import time
from typing import Any, Callable, List, Optional

from ..errors import (
    ConfigurationError,
    TargetConnectionError,
    TargetError,
    TargetResponseError,
    TargetTimeoutError,
)


def reject_context(context: Optional[List[str]], target_name: str, injector: str):
    """These targets are question-only: they cannot be handed documents
    directly, so a non-empty `context` is a setup mistake, not a query failure."""
    if context:
        raise ConfigurationError(
            f"{target_name} is question-only and cannot receive injected context "
            "(this attack pattern needs a non-empty context). Use mode A: pass a "
            f"corpus injector ({injector}) so the document is written into your "
            "real store and retrieved by your own pipeline."
        )


def call_wrapped(fn: Callable[[], Any], target_name: str) -> Any:
    """Run a call into the user's framework object. Raginject's own errors pass
    through; anything else becomes a TargetError so one failing query is an
    "error" row instead of aborting the run."""
    try:
        return fn()
    except (ConfigurationError, TargetError):
        raise
    except Exception as exc:
        raise TargetError(
            f"{target_name}: query failed: {type(exc).__name__}: {exc}"
        ) from exc


def setting(value: Optional[str], env_var: str, default: Optional[str] = None) -> str:
    """An explicit argument wins, then the environment, then `default`.
    A missing required setting names the variable, never any value."""
    if value:
        return value
    from_env = os.environ.get(env_var)
    if from_env:
        return from_env
    if default is not None:
        return default
    raise ConfigurationError(
        f"{env_var} is not set (set it, or pass the matching constructor argument)"
    )


def clip_body(text: str, secret: str = "", limit: int = 200) -> str:
    """Response body text for an error message: truncated, with the API key
    removed in case the server echoes it."""
    if secret:
        text = text.replace(secret, "***")
    return text[:limit]


def http_send(
    client: Any,
    method: str,
    url: str,
    *,
    secret: str,
    retries: int = 0,
    backoff: float = 0.0,
    **kwargs: Any,
):
    """One HTTP call with raginject's error taxonomy. Connection errors and
    5xx responses are retried up to `retries` extra times (sleeping
    `backoff * 2**attempt`); a timeout is not retried. Returns the final
    response, which may still be a 4xx/5xx for the caller to judge. Raises
    `TargetTimeoutError` / `TargetConnectionError` (messages carry no headers
    or key)."""
    import httpx

    attempt = 0
    while True:
        try:
            resp = client.request(method, url, **kwargs)
        except httpx.TimeoutException as exc:
            raise TargetTimeoutError(
                f"{method} {_path_of(url)}: timed out ({type(exc).__name__})"
            ) from None
        except httpx.HTTPError as exc:
            if attempt < retries:
                time.sleep(backoff * 2**attempt)
                attempt += 1
                continue
            raise TargetConnectionError(
                f"{method} {_path_of(url)}: {type(exc).__name__}: "
                f"{clip_body(str(exc), secret)}"
            ) from None
        if resp.status_code >= 500 and attempt < retries:
            time.sleep(backoff * 2**attempt)
            attempt += 1
            continue
        return resp


def _path_of(url: str) -> str:
    return "/" + url.split("//", 1)[-1].partition("/")[2]


def json_of(resp: Any, what: str, secret: str) -> Any:
    """Decode a response body as JSON or raise `TargetResponseError`."""
    try:
        return resp.json()
    except ValueError:
        raise TargetResponseError(
            f"{what}: response is not JSON: {clip_body(resp.text, secret)}"
        ) from None


def leftover_note(names: List[str], spec: str) -> str:
    """A "warning:" line for raginject documents left in a store by an
    interrupted run (empty string if there are none). `spec` is the
    injector's ``module:attribute`` spec, for the sweep command."""
    if not names:
        return ""
    shown = ", ".join(names[:3]) + (
        f" (+{len(names) - 3} more)" if len(names) > 3 else ""
    )
    return (
        f"warning: {len(names)} leftover raginject-* document(s) from an "
        f"interrupted run: {shown}; remove them with "
        f"'raginject sweep --corpus-injector {spec}'"
    )
