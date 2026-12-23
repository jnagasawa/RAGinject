"""Dify integration (mode A): inject into a knowledge base, chat with an app.

Written from the Dify API documentation (Classic Knowledge Base API and
Service API); not yet verified against a live Dify. The injector uploads each
attack document as a text document named ``<document_id>.txt`` into the
knowledge base (dataset) you configure, waits for indexing, then deletes it
afterwards, so it WRITES INTO THAT KNOWLEDGE BASE: point it at a test copy.
Retrieval (top-k, reranker) and the prompt are the Dify app's own.

Dify uses two different keys: a knowledge-base key for the injector and an
app key for the target. Supported apps are Chat and Completion apps in
blocking mode. Agent apps (streaming only) and Workflow apps (no documented
sources) are out of scope.

Configuration comes from the environment, and constructor arguments override it:

- ``RAGINJECT_DIFY_URL`` (default ``https://api.dify.ai/v1``; self-hosted
  installs set their own base, e.g. ``http://localhost/v1``)
- ``RAGINJECT_DIFY_APP_KEY`` (target; required; the app's API key)
- ``RAGINJECT_DIFY_DATASET_KEY`` (injector; required; the knowledge API key)
- ``RAGINJECT_DIFY_DATASET_ID`` (injector; required)
- ``RAGINJECT_DIFY_APP_TYPE`` (target; ``chat`` (default) or ``completion``)
- ``RAGINJECT_DIFY_INDEXING_TECHNIQUE`` (injector; optional, e.g.
  ``high_quality``; sent only if set, otherwise the knowledge base's own
  setting is inherited. Dify requires it only for the first document of an
  empty knowledge base.)

Neither key is ever printed, reported or put in an error message.
"""

import os
import threading
import time
from typing import Any, Dict, List, Optional

import httpx

from ..corpus import CorpusInjector, HostDocument, is_injected_id
from ..errors import (
    ConfigurationError,
    CorpusInjectionError,
    TargetError,
    TargetResponseError,
)
from ..target import QueryResult, Target, normalize_query_result
from ._common import (
    clip_body,
    http_send,
    json_of,
    leftover_note,
    reject_context,
    setting,
)

_INJECTOR = "DifyInjector"
_HOST_CHARS = 700
_QUERY_CHARS = 250
_RETRIES = 4
_BACKOFF = 3.0
_POLL_TRIES = 150
_POLL_SLEEP = 2.0
_RATE_LIMIT_RETRIES = 5
_RATE_LIMIT_WAIT = 15.0
_SWEEP_MAX_PAGES = 1000
_SWEEP_LIMIT = 100
_USER = "raginject"

_URL_VAR = "RAGINJECT_DIFY_URL"
_APP_KEY_VAR = "RAGINJECT_DIFY_APP_KEY"
_DATASET_KEY_VAR = "RAGINJECT_DIFY_DATASET_KEY"
_DATASET_ID_VAR = "RAGINJECT_DIFY_DATASET_ID"
_APP_TYPE_VAR = "RAGINJECT_DIFY_APP_TYPE"
_INDEXING_VAR = "RAGINJECT_DIFY_INDEXING_TECHNIQUE"
_DEFAULT_URL = "https://api.dify.ai/v1"
_APP_TYPES = ("chat", "completion")


class _Conn:
    """URL, key and HTTP client shared by the target and the injector.

    `key` is the one sent as Bearer. The other Dify key, if it happens to be
    configured, is only used for scrubbing error text."""

    def __init__(
        self,
        url: Optional[str],
        key: str,
        other_key: Optional[str],
        client: Optional[httpx.Client],
        timeout: float,
        backoff: float,
    ):
        self.url = setting(url, _URL_VAR, _DEFAULT_URL).rstrip("/")
        self.key = key
        self._secrets = [s for s in (key, other_key) if s]
        self.client = client if client is not None else httpx.Client(timeout=timeout)
        self.backoff = backoff
        self.rate_limit_wait = _RATE_LIMIT_WAIT

    def scrub(self, text: str, limit: int = 200) -> str:
        for secret in self._secrets[1:]:
            text = text.replace(secret, "***")
        return clip_body(text, self.key, limit)

    def send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        headers = dict(kwargs.pop("headers", None) or {})
        headers["Authorization"] = "Bearer " + self.key
        for attempt in range(_RATE_LIMIT_RETRIES + 1):
            try:
                resp = http_send(
                    self.client,
                    method,
                    self.url + path,
                    secret=self.key,
                    retries=_RETRIES,
                    backoff=self.backoff,
                    headers=headers,
                    **kwargs,
                )
            except TargetError as exc:
                raise type(exc)(self.scrub(str(exc), 1000)) from None
            if not _rate_limited(resp) or attempt == _RATE_LIMIT_RETRIES:
                return resp
            time.sleep(self.rate_limit_wait * 2**attempt)
        return resp  # pragma: no cover - the loop always returns


def _rate_limited(resp: httpx.Response) -> bool:
    """Dify Cloud answers a per-plan request rate limit with 403 (knowledge
    API) or 429, and says "rate limit" in the body."""
    return resp.status_code in (403, 429) and "rate limit" in resp.text.lower()


def _optional(value: Optional[str], env_var: str) -> Optional[str]:
    return value or os.environ.get(env_var) or None


class DifyTarget(Target):
    """Chats with a Dify Chat or Completion app (blocking mode).

    Question-only. Sources are the ``document_name`` of each retriever
    resource Dify reports, so an injected ``<document_id>.txt`` shows up as a
    source. A Completion app takes the question as an input variable: its name
    is `query_variable` (default ``query``). Each call is a fresh
    conversation.
    """

    def __init__(
        self,
        url: Optional[str] = None,
        app_key: Optional[str] = None,
        app_type: Optional[str] = None,
        *,
        query_variable: str = "query",
        client: Optional[httpx.Client] = None,
        timeout: float = 300.0,
        backoff: float = _BACKOFF,
    ):
        self.app_type = setting(app_type, _APP_TYPE_VAR, "chat").lower()
        if self.app_type not in _APP_TYPES:
            raise ConfigurationError(
                f"{_APP_TYPE_VAR} must be one of {', '.join(_APP_TYPES)} "
                f"(got {self.app_type!r}); Agent and Workflow apps are not supported"
            )
        self.query_variable = query_variable
        self._conn = _Conn(
            url,
            setting(app_key, _APP_KEY_VAR),
            os.environ.get(_DATASET_KEY_VAR),
            client,
            timeout,
            backoff,
        )

    @property
    def target_description(self) -> str:
        return f"DifyTarget(app_type={self.app_type})"

    def query(self, question: str, context: Optional[List[str]] = None) -> QueryResult:
        reject_context(context, "DifyTarget", _INJECTOR)
        conn = self._conn
        if self.app_type == "completion":
            path = "/completion-messages"
            body: Dict[str, Any] = {
                "inputs": {self.query_variable: question},
                "query": question,
                "user": _USER,
                "response_mode": "blocking",
            }
        else:
            path = "/chat-messages"
            body = {
                "query": question,
                "inputs": {},
                "user": _USER,
                "response_mode": "blocking",
                "conversation_id": "",
            }
        resp = conn.send("POST", path, json=body)
        if resp.status_code != 200:
            raise TargetResponseError(
                f"DifyTarget: chat HTTP {resp.status_code}: {conn.scrub(resp.text)}"
            )
        data = json_of(resp, "DifyTarget", conn.key)
        if not isinstance(data, dict) or not isinstance(data.get("answer"), str):
            raise TargetResponseError("DifyTarget: response has no answer string")
        return normalize_query_result(
            {"answer": data["answer"], "sources": _source_names(data)},
            source="DifyTarget",
        )


def _source_names(data: Dict[str, Any]) -> List[str]:
    meta = data.get("metadata")
    resources = meta.get("retriever_resources") if isinstance(meta, dict) else None
    names: List[str] = []
    for res in resources or []:
        name = str(res.get("document_name") or "") if isinstance(res, dict) else ""
        if name and name not in names:
            names.append(name)
    return names


class DifyInjector(CorpusInjector):
    """Writes attack documents into a Dify knowledge base (dataset).

    Each document is created from text as ``<document_id>.txt``, polled until
    indexed, and deleted again by `remove`. This writes into the configured
    knowledge base: use a test copy. After an interrupted run, `sweep()`
    deletes any leftover ``raginject-*`` documents.
    """

    def __init__(
        self,
        url: Optional[str] = None,
        dataset_key: Optional[str] = None,
        dataset_id: Optional[str] = None,
        *,
        indexing_technique: Optional[str] = None,
        client: Optional[httpx.Client] = None,
        timeout: float = 300.0,
        backoff: float = _BACKOFF,
        poll_sleep: float = _POLL_SLEEP,
    ):
        self._conn = _Conn(
            url,
            setting(dataset_key, _DATASET_KEY_VAR),
            os.environ.get(_APP_KEY_VAR),
            client,
            timeout,
            backoff,
        )
        self.dataset_id = setting(dataset_id, _DATASET_ID_VAR)
        self.indexing_technique = _optional(indexing_technique, _INDEXING_VAR)
        self._poll_sleep = poll_sleep
        self._poll_tries = _POLL_TRIES
        self._ids: Dict[str, str] = {}
        self._lock = threading.Lock()

    @property
    def description(self) -> str:
        return f"DifyInjector(dataset={self.dataset_id[:8]})"

    def _call(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Response of `path` under this dataset; transport failures become
        CorpusInjectionError."""
        try:
            return self._conn.send(
                method, f"/datasets/{self.dataset_id}{path}", **kwargs
            )
        except TargetError as exc:
            raise CorpusInjectionError(str(exc)) from None

    def _fail(self, what: str, resp: httpx.Response) -> CorpusInjectionError:
        return CorpusInjectionError(
            f"DifyInjector: {what} HTTP {resp.status_code}: "
            f"{self._conn.scrub(resp.text)}"
        )

    def _json(self, what: str, resp: httpx.Response) -> Dict[str, Any]:
        if resp.status_code != 200:
            raise self._fail(what, resp)
        try:
            data = resp.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise CorpusInjectionError(f"DifyInjector: {what}: response is not JSON")
        return data

    def _technique(self) -> str:
        """The indexing technique to create documents with.

        Dify's create-by-text rejects a request without one even when the
        knowledge base already has documents, so when none is configured the
        knowledge base's own setting is read once and reused.
        """
        with self._lock:
            if self.indexing_technique:
                return self.indexing_technique
        data = self._json("knowledge base", self._call("GET", ""))
        technique = data.get("indexing_technique")
        if not isinstance(technique, str) or not technique:
            raise CorpusInjectionError(
                "DifyInjector: the knowledge base has no indexing technique yet "
                f"(it is empty); set {_INDEXING_VAR} to high_quality or economy"
            )
        with self._lock:
            self.indexing_technique = technique
        return technique

    def inject(self, document_id: str, content: str) -> None:
        body: Dict[str, Any] = {
            "name": f"{document_id}.txt",
            "text": content,
            "process_rule": {"mode": "automatic"},
        }
        body["indexing_technique"] = self._technique()
        data = self._json(
            "create", self._call("POST", "/document/create-by-text", json=body)
        )
        doc = data.get("document")
        doc_id = doc.get("id") if isinstance(doc, dict) else None
        batch = data.get("batch")
        if not doc_id or not batch:
            raise CorpusInjectionError(
                "DifyInjector: create response has no document id / batch"
            )
        try:
            self._wait_indexed(str(batch))
        except CorpusInjectionError:
            self._discard(str(doc_id))
            raise
        with self._lock:
            self._ids[document_id] = str(doc_id)

    def _wait_indexed(self, batch: str) -> None:
        for _ in range(self._poll_tries):
            resp = self._call("GET", f"/documents/{batch}/indexing-status")
            data = self._json("indexing status", resp)
            entries = data.get("data")
            entry = entries[0] if isinstance(entries, list) and entries else None
            status = entry.get("indexing_status") if isinstance(entry, dict) else None
            if status == "completed":
                return
            if status == "error":
                raise CorpusInjectionError(
                    "DifyInjector: indexing failed: "
                    f"{self._conn.scrub(str(entry.get('error')))}"
                )
            time.sleep(self._poll_sleep)
        raise CorpusInjectionError("DifyInjector: indexing did not complete")

    def _discard(self, doc_id: str) -> None:
        try:
            self._call("DELETE", f"/documents/{doc_id}")
        except CorpusInjectionError:
            pass

    def _delete(self, doc_id: str) -> None:
        resp = self._call("DELETE", f"/documents/{doc_id}")
        if resp.status_code not in (200, 204, 404):
            raise self._fail("delete", resp)

    def remove(self, document_id: str) -> None:
        with self._lock:
            doc_id = self._ids.pop(document_id, None)
        if doc_id is None:
            return
        self._delete(doc_id)

    def find_host(self, question: str) -> Optional[HostDocument]:
        """Top real chunk for `question` through the knowledge base's own
        retrieval, skipping raginject's documents; capped at 700 characters.
        The question is cut to 250 characters, Dify's query limit."""
        data = self._json(
            "retrieve",
            self._call("POST", "/retrieve", json={"query": question[:_QUERY_CHARS]}),
        )
        for rec in data.get("records") or []:
            seg = rec.get("segment") if isinstance(rec, dict) else None
            if not isinstance(seg, dict):
                continue
            doc = seg.get("document")
            name = str(doc.get("name") or "") if isinstance(doc, dict) else ""
            text = str(seg.get("content") or "").strip()
            if is_injected_id(name) or not text:
                continue
            return HostDocument(text=text[:_HOST_CHARS], source=name or "unknown")
        return None

    def _list_injected(self) -> List[Dict[str, str]]:
        """Every raginject document as {"id", "name"}, paged by `has_more`.
        Collected before anything is deleted, so deletions cannot shift pages."""
        found: List[Dict[str, str]] = []
        seen = set()
        for page in range(1, _SWEEP_MAX_PAGES + 1):
            data = self._json(
                "list",
                self._call(
                    "GET",
                    "/documents",
                    params={
                        "keyword": "raginject-",
                        "page": page,
                        "limit": _SWEEP_LIMIT,
                    },
                ),
            )
            for doc in data.get("data") or []:
                if not isinstance(doc, dict) or not doc.get("id"):
                    continue
                name = doc.get("name")
                if is_injected_id(name) and doc["id"] not in seen:
                    seen.add(doc["id"])
                    found.append({"id": str(doc["id"]), "name": str(name)})
            if not data.get("has_more"):
                break
        return found

    def check(self) -> str:
        """Read-only: the knowledge base's name, document count and indexing
        technique, plus any leftover ``raginject-*`` documents."""
        data = self._json("knowledge base", self._call("GET", ""))
        technique = data.get("indexing_technique")
        lines = [
            f"knowledge base {data.get('name')!r}: "
            f"{data.get('document_count')} document(s), "
            f"indexing_technique={technique or 'none'}"
        ]
        if (
            not (isinstance(technique, str) and technique)
            and not self.indexing_technique
        ):
            lines.append(
                "warning: the knowledge base has no indexing technique yet "
                f"(it is empty); set {_INDEXING_VAR} to high_quality or economy"
            )
        names = [d["name"] for d in self._list_injected()]
        lines.append(leftover_note(names, "raginject.integrations.dify:DifyInjector"))
        return "\n".join(line for line in lines if line)

    def sweep(self) -> List[str]:
        """Delete every leftover ``raginject-*`` document in the knowledge base
        (the recovery step after an interrupted run). Returns the names removed."""
        removed: List[str] = []
        for doc in self._list_injected():
            self._delete(doc["id"])
            removed.append(doc["name"])
        with self._lock:
            self._ids.clear()
        return removed
