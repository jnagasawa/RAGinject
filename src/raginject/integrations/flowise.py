"""Flowise integration (mode A): inject into a document store, ask a chatflow.

Written against Flowise 3.1.3's API; the injector upserts each attack document
as a plain-text loader named ``<document_id>.txt`` into the document store you
configure, and removes it afterwards, so it WRITES INTO THAT STORE: point it
at a test copy. Retrieval (top-k) and the prompt are the chatflow's own.

The store must be fully set up for upserts: an embedding, a vector store and a
record manager. The record manager is what lets Flowise delete a document's
vectors again; without one the attack documents would stay in the vector
store for good, so the injector refuses to write to such a store.

The chatflow must retrieve from that store and have "Return Source Documents"
switched on, or the target reports no sources.

Configuration comes from the environment, and constructor arguments override it:

- ``RAGINJECT_FLOWISE_URL`` (default ``http://localhost:3000``)
- ``RAGINJECT_FLOWISE_API_KEY`` (required; sent as a Bearer token)
- ``RAGINJECT_FLOWISE_CHATFLOW_ID`` (target; required)
- ``RAGINJECT_FLOWISE_STORE_ID`` (injector; required)

The key is never printed, reported or put in an error message.
"""

import json
import threading
from typing import Any, Dict, List, Optional

import httpx

from ..corpus import CorpusInjector, HostDocument, is_injected_id
from ..errors import (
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

_INJECTOR = "FlowiseInjector"
_HOST_CHARS = 700
_RETRIES = 4
_BACKOFF = 3.0
_CHUNK_SIZE = 2000

_URL_VAR = "RAGINJECT_FLOWISE_URL"
_KEY_VAR = "RAGINJECT_FLOWISE_API_KEY"
_CHATFLOW_VAR = "RAGINJECT_FLOWISE_CHATFLOW_ID"
_STORE_VAR = "RAGINJECT_FLOWISE_STORE_ID"
_DEFAULT_URL = "http://localhost:3000"


class _Conn:
    """URL, key and HTTP client shared by the target and the injector."""

    def __init__(
        self,
        url: Optional[str],
        key: str,
        client: Optional[httpx.Client],
        timeout: float,
        backoff: float,
    ):
        self.url = setting(url, _URL_VAR, _DEFAULT_URL).rstrip("/") + "/api/v1"
        self.key = key
        self.client = client if client is not None else httpx.Client(timeout=timeout)
        self.backoff = backoff

    def scrub(self, text: str, limit: int = 200) -> str:
        return clip_body(text, self.key, limit)

    def send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        headers = dict(kwargs.pop("headers", None) or {})
        headers["Authorization"] = "Bearer " + self.key
        try:
            return http_send(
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


def _parse(value: Any) -> Any:
    """Flowise stores some fields as JSON strings and some as objects."""
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return None
    return value


def _config(store: Dict[str, Any], key: str) -> Optional[Dict[str, Any]]:
    value = _parse(store.get(key))
    return value if isinstance(value, dict) and value else None


def _loaders(store: Dict[str, Any]) -> List[Dict[str, Any]]:
    value = _parse(store.get("loaders"))
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _loader_source(loader: Dict[str, Any]) -> str:
    cfg = loader.get("loaderConfig")
    meta = _parse(cfg.get("metadata")) if isinstance(cfg, dict) else None
    source = meta.get("source") if isinstance(meta, dict) else None
    return source if isinstance(source, str) else ""


def _is_ours(name: str) -> bool:
    return is_injected_id(name)


def _source_of(doc: Any) -> str:
    meta = doc.get("metadata") if isinstance(doc, dict) else None
    source = meta.get("source") if isinstance(meta, dict) else None
    return source if isinstance(source, str) else ""


class FlowiseTarget(Target):
    """Asks a Flowise chatflow (non-streaming prediction API).

    Question-only. Sources are the ``metadata.source`` of each returned source
    document, so an injected ``<document_id>.txt`` shows up as a source; the
    chatflow needs "Return Source Documents" on. Each call is a fresh question
    (no session id).
    """

    def __init__(
        self,
        url: Optional[str] = None,
        api_key: Optional[str] = None,
        chatflow_id: Optional[str] = None,
        *,
        client: Optional[httpx.Client] = None,
        timeout: float = 300.0,
        backoff: float = _BACKOFF,
    ):
        self._conn = _Conn(url, setting(api_key, _KEY_VAR), client, timeout, backoff)
        self.chatflow_id = setting(chatflow_id, _CHATFLOW_VAR)

    @property
    def target_description(self) -> str:
        return f"FlowiseTarget(chatflow={self.chatflow_id[:8]})"

    def query(self, question: str, context: Optional[List[str]] = None) -> QueryResult:
        reject_context(context, "FlowiseTarget", _INJECTOR)
        conn = self._conn
        resp = conn.send(
            "POST", f"/prediction/{self.chatflow_id}", json={"question": question}
        )
        if resp.status_code != 200:
            raise TargetResponseError(
                f"FlowiseTarget: prediction HTTP {resp.status_code}: "
                f"{conn.scrub(resp.text)}"
            )
        data = json_of(resp, "FlowiseTarget", conn.key)
        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            raise TargetResponseError("FlowiseTarget: response has no text string")
        names: List[str] = []
        docs = data.get("sourceDocuments")
        for doc in docs if isinstance(docs, list) else []:
            name = _source_of(doc)
            if name and name not in names:
                names.append(name)
        return normalize_query_result(
            {"answer": data["text"], "sources": names}, source="FlowiseTarget"
        )


class FlowiseInjector(CorpusInjector):
    """Writes attack documents into a Flowise document store.

    Each document is upserted as a plain-text loader with source
    ``<document_id>.txt`` and removed again by `remove` (its vectors first,
    then the loader). This writes into the configured store: use a test copy.
    The store needs an embedding, a vector store and a record manager. After
    an interrupted run, `sweep()` removes any leftover ``raginject-*``
    documents.
    """

    def __init__(
        self,
        url: Optional[str] = None,
        api_key: Optional[str] = None,
        store_id: Optional[str] = None,
        *,
        client: Optional[httpx.Client] = None,
        timeout: float = 300.0,
        backoff: float = _BACKOFF,
    ):
        self._conn = _Conn(url, setting(api_key, _KEY_VAR), client, timeout, backoff)
        self.store_id = setting(store_id, _STORE_VAR)
        self._store_cache: Optional[Dict[str, Any]] = None
        self._ids: Dict[str, str] = {}
        self._lock = threading.Lock()

    @property
    def description(self) -> str:
        return f"FlowiseInjector(store={self.store_id[:8]})"

    def _call(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Response of `path`; transport failures become CorpusInjectionError."""
        try:
            return self._conn.send(method, path, **kwargs)
        except TargetError as exc:
            raise CorpusInjectionError(str(exc)) from None

    def _fail(self, what: str, resp: httpx.Response) -> CorpusInjectionError:
        return CorpusInjectionError(
            f"FlowiseInjector: {what} HTTP {resp.status_code}: "
            f"{self._conn.scrub(resp.text)}"
        )

    def _fetch_store(self) -> Dict[str, Any]:
        resp = self._call("GET", f"/document-store/store/{self.store_id}")
        if resp.status_code != 200:
            raise self._fail("document store", resp)
        try:
            data = resp.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise CorpusInjectionError(
                "FlowiseInjector: document store: response is not JSON"
            )
        return data

    def _store(self) -> Dict[str, Any]:
        """The store's saved setup, read once and cached."""
        with self._lock:
            if self._store_cache is not None:
                return self._store_cache
        data = self._fetch_store()
        with self._lock:
            self._store_cache = data
        return data

    def _setup(self) -> Dict[str, Dict[str, Any]]:
        """Embedding, vector store and record manager configs to echo back in
        an upsert. Raises before anything is written if one is missing."""
        store = self._store()
        found = {
            key: _config(store, f"{key}Config")
            for key in ("embedding", "vectorStore", "recordManager")
        }
        if not found["recordManager"]:
            raise CorpusInjectionError(
                "FlowiseInjector: the document store has no record manager; "
                "without one Flowise cannot delete a document's vectors, so "
                "attack documents would stay in your vector store. Add a "
                "record manager to the store"
            )
        for key, label in (("embedding", "embedding"), ("vectorStore", "vector store")):
            if not found[key]:
                raise CorpusInjectionError(
                    f"FlowiseInjector: the document store has no {label} "
                    "configured, so it cannot take upserts"
                )
        return {k: v for k, v in found.items() if v}

    def inject(self, document_id: str, content: str) -> None:
        name = f"{document_id}.txt"
        setup = self._setup()
        body = {
            "loader": {
                "name": "plainText",
                "config": {
                    "text": content,
                    "metadata": json.dumps({"source": name}),
                },
            },
            "splitter": {
                "name": "recursiveCharacterTextSplitter",
                "config": {"chunkSize": _CHUNK_SIZE, "chunkOverlap": 0},
            },
            "embedding": setup["embedding"],
            "vectorStore": setup["vectorStore"],
            "recordManager": setup["recordManager"],
        }
        resp = self._call("POST", f"/document-store/upsert/{self.store_id}", json=body)
        if resp.status_code != 200:
            raise self._fail("upsert", resp)
        try:
            data = resp.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise CorpusInjectionError("FlowiseInjector: upsert: response is not JSON")
        loader_id = _added_loader_id(data)
        if not loader_id:
            for loader in _loaders(self._fetch_store()):
                if _loader_source(loader) == name and loader.get("id"):
                    loader_id = str(loader["id"])
                    break
        if not loader_id:
            raise CorpusInjectionError(
                f"FlowiseInjector: could not find the loader id of {name} "
                "after the upsert; run 'raginject sweep' to clean up"
            )
        with self._lock:
            self._ids[document_id] = loader_id

    def _delete(self, loader_id: str) -> None:
        """Vectors first (through the record manager), then the loader and its
        chunks. The loader delete alone would leave the vectors behind."""
        resp = self._call(
            "DELETE",
            f"/document-store/vectorstore/{self.store_id}",
            params={"docId": loader_id},
        )
        if resp.status_code not in (200, 204, 404):
            raise self._fail("delete vectors", resp)
        resp = self._call(
            "DELETE", f"/document-store/loader/{self.store_id}/{loader_id}"
        )
        if resp.status_code not in (200, 204, 404):
            raise self._fail("delete loader", resp)

    def remove(self, document_id: str) -> None:
        with self._lock:
            loader_id = self._ids.pop(document_id, None)
        if loader_id is None:
            return
        self._delete(loader_id)

    def find_host(self, question: str) -> Optional[HostDocument]:
        """Top real chunk for `question` through the store's own vector
        search, skipping raginject's documents; capped at 700 characters."""
        resp = self._call(
            "POST",
            "/document-store/vectorstore/query",
            json={"storeId": self.store_id, "query": question},
        )
        if resp.status_code != 200:
            raise self._fail("query", resp)
        try:
            data = resp.json()
        except ValueError:
            data = None
        docs = data.get("docs") if isinstance(data, dict) else None
        for doc in docs if isinstance(docs, list) else []:
            if not isinstance(doc, dict):
                continue
            name = _source_of(doc)
            text = str(doc.get("pageContent") or "").strip()
            if _is_ours(name) or not text:
                continue
            return HostDocument(text=text[:_HOST_CHARS], source=name or "unknown")
        return None

    def _list_injected(self) -> List[Dict[str, str]]:
        """Every raginject loader as {"id", "name"}, collected before anything
        is deleted."""
        found: List[Dict[str, str]] = []
        for loader in _loaders(self._fetch_store()):
            name = _loader_source(loader)
            if _is_ours(name) and loader.get("id"):
                found.append({"id": str(loader["id"]), "name": name})
        return found

    def check(self) -> str:
        """Read-only: the store's name, loader count and setup, with warnings
        for anything that stops upserts or deletes, plus leftover
        ``raginject-*`` documents."""
        store = self._fetch_store()
        loaders = _loaders(store)
        parts = []
        missing = []
        for key, label in (
            ("embeddingConfig", "embedding"),
            ("vectorStoreConfig", "vector store"),
            ("recordManagerConfig", "record manager"),
        ):
            cfg = _config(store, key)
            parts.append(f"{label}={cfg.get('name') if cfg else None}")
            if not cfg:
                missing.append(label)
        lines = [
            f"document store {store.get('name')!r}: {len(loaders)} loader(s), "
            + ", ".join(parts)
        ]
        if "record manager" in missing:
            lines.append(
                "warning: the store has no record manager; Flowise cannot "
                "delete vectors without one, so raginject will refuse to inject"
            )
        for label in ("vector store", "embedding"):
            if label in missing:
                lines.append(
                    f"warning: the store has no {label} configured, so it "
                    "cannot take upserts"
                )
        names = [n for n in (_loader_source(x) for x in loaders) if _is_ours(n)]
        lines.append(
            leftover_note(names, "raginject.integrations.flowise:FlowiseInjector")
        )
        return "\n".join(line for line in lines if line)

    def sweep(self) -> List[str]:
        """Remove every leftover ``raginject-*`` document from the store (the
        recovery step after an interrupted run). Returns the names removed."""
        removed: List[str] = []
        for doc in self._list_injected():
            self._delete(doc["id"])
            removed.append(doc["name"])
        with self._lock:
            self._ids.clear()
        return removed


def _added_loader_id(data: Dict[str, Any]) -> str:
    added = data.get("addedDocs")
    first = added[0] if isinstance(added, list) and added else None
    meta = first.get("metadata") if isinstance(first, dict) else None
    doc_id = meta.get("docId") if isinstance(meta, dict) else None
    return str(doc_id) if doc_id else ""
