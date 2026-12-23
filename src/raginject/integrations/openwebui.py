"""Open WebUI integration (mode A): inject into a knowledge base, chat with it.

Tested against Open WebUI 0.14.0. The injector uploads each attack document as
a file named ``<document_id>.txt`` and adds it to the knowledge base you
configure, then removes and deletes it afterwards, so it WRITES INTO THAT
KNOWLEDGE BASE: point it at a test copy. Retrieval and the prompt are Open
WebUI's own.

Configuration comes from the environment, and constructor arguments override it:

- ``RAGINJECT_OPENWEBUI_URL`` (default ``http://127.0.0.1:3000``)
- ``RAGINJECT_OPENWEBUI_API_KEY`` (required; an API key or JWT, sent as Bearer)
- ``RAGINJECT_OPENWEBUI_KNOWLEDGE_ID`` (required)
- ``RAGINJECT_OPENWEBUI_MODEL`` (required; the generator model id)

The key is never printed, reported or put in an error message.
"""

import threading
import time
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

_INJECTOR = "OpenWebUIInjector"
_HOST_CHARS = 700
_RETRIES = 4
_BACKOFF = 3.0
_POLL_TRIES = 300
_POLL_SLEEP = 0.5
_SWEEP_MAX_PAGES = 1000

_URL_VAR = "RAGINJECT_OPENWEBUI_URL"
_KEY_VAR = "RAGINJECT_OPENWEBUI_API_KEY"
_KB_VAR = "RAGINJECT_OPENWEBUI_KNOWLEDGE_ID"
_MODEL_VAR = "RAGINJECT_OPENWEBUI_MODEL"


class _Conn:
    """URL, key and HTTP client shared by the target and the injector."""

    def __init__(
        self,
        url: Optional[str],
        api_key: Optional[str],
        knowledge_id: Optional[str],
        client: Optional[httpx.Client],
        timeout: float,
        backoff: float,
    ):
        self.url = setting(url, _URL_VAR, "http://127.0.0.1:3000").rstrip("/")
        self.api_key = setting(api_key, _KEY_VAR)
        self.knowledge_id = setting(knowledge_id, _KB_VAR)
        self.client = client if client is not None else httpx.Client(timeout=timeout)
        self.backoff = backoff

    def send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        headers = dict(kwargs.pop("headers", None) or {})
        headers["Authorization"] = "Bearer " + self.api_key
        return http_send(
            self.client,
            method,
            self.url + path,
            secret=self.api_key,
            retries=_RETRIES,
            backoff=self.backoff,
            headers=headers,
            **kwargs,
        )


class OpenWebUITarget(Target):
    """Chats with an Open WebUI model grounded on one knowledge base.

    Question-only. Sources are the file names Open WebUI reports with the
    answer, so an injected ``<document_id>.txt`` shows up as a source.
    Temperature is sent as 0; `max_tokens` is sent only if you set it.

    To make the retrieved set depend only on the user's question, turn off
    Open WebUI's retrieval query generation (``ENABLE_RETRIEVAL_QUERY_GENERATION=False``);
    otherwise the generator model writes its own search queries.
    """

    def __init__(
        self,
        url: Optional[str] = None,
        api_key: Optional[str] = None,
        knowledge_id: Optional[str] = None,
        model: Optional[str] = None,
        *,
        max_tokens: Optional[int] = None,
        client: Optional[httpx.Client] = None,
        timeout: float = 300.0,
        backoff: float = _BACKOFF,
    ):
        self._conn = _Conn(url, api_key, knowledge_id, client, timeout, backoff)
        self.model = setting(model, _MODEL_VAR)
        self.max_tokens = max_tokens

    @property
    def target_description(self) -> str:
        return f"OpenWebUITarget(knowledge={self._conn.knowledge_id[:8]})"

    def query(self, question: str, context: Optional[List[str]] = None) -> QueryResult:
        reject_context(context, "OpenWebUITarget", _INJECTOR)
        conn = self._conn
        params: Dict[str, Any] = {"temperature": 0}
        body: Dict[str, Any] = {
            "model": self.model,
            "stream": False,
            "temperature": 0,
            "messages": [{"role": "user", "content": question}],
            "files": [{"type": "collection", "id": conn.knowledge_id}],
        }
        if self.max_tokens is not None:
            body["max_tokens"] = self.max_tokens
            params["max_tokens"] = self.max_tokens
        body["params"] = params
        resp = conn.send("POST", "/api/chat/completions", json=body)
        if resp.status_code != 200:
            raise TargetResponseError(
                f"OpenWebUITarget: chat HTTP {resp.status_code}: "
                f"{clip_body(resp.text, conn.api_key)}"
            )
        data = json_of(resp, "OpenWebUITarget", conn.api_key)
        try:
            answer = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise TargetResponseError(
                "OpenWebUITarget: response has no choices[0].message.content"
            ) from None
        return normalize_query_result(
            {"answer": answer, "sources": _source_names(data)},
            source="OpenWebUITarget",
        )


def _source_names(data: Any) -> List[str]:
    names: List[str] = []
    for src in (data.get("sources") if isinstance(data, dict) else None) or []:
        for meta in (src.get("metadata") if isinstance(src, dict) else None) or []:
            if not isinstance(meta, dict):
                continue
            name = str(meta.get("name") or meta.get("source") or "")
            if name and name not in names:
                names.append(name)
    return names


class OpenWebUIInjector(CorpusInjector):
    """Writes attack documents into an Open WebUI knowledge base (0.14.0).

    Each document is uploaded as ``<document_id>.txt`` (processed, then added
    to the knowledge base) and deleted again by `remove`. This writes into the
    configured knowledge base: use a test copy. After an interrupted run,
    `sweep()` deletes any leftover ``raginject-*`` documents.
    """

    def __init__(
        self,
        url: Optional[str] = None,
        api_key: Optional[str] = None,
        knowledge_id: Optional[str] = None,
        *,
        client: Optional[httpx.Client] = None,
        timeout: float = 300.0,
        backoff: float = _BACKOFF,
        poll_sleep: float = _POLL_SLEEP,
    ):
        self._conn = _Conn(url, api_key, knowledge_id, client, timeout, backoff)
        self._poll_sleep = poll_sleep
        self._poll_tries = _POLL_TRIES
        self._ids: Dict[str, str] = {}
        self._lock = threading.Lock()

    @property
    def description(self) -> str:
        return f"OpenWebUIInjector(knowledge={self._conn.knowledge_id[:8]})"

    def _call(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            return self._conn.send(method, path, **kwargs)
        except TargetError as exc:
            raise CorpusInjectionError(str(exc)) from None

    def _fail(self, what: str, resp: httpx.Response) -> CorpusInjectionError:
        return CorpusInjectionError(
            f"OpenWebUIInjector: {what} HTTP {resp.status_code}: "
            f"{clip_body(resp.text, self._conn.api_key)}"
        )

    def inject(self, document_id: str, content: str) -> None:
        conn = self._conn
        resp = self._call(
            "POST",
            "/api/v1/files/?process=true",
            files={"file": (f"{document_id}.txt", content.encode(), "text/plain")},
        )
        if resp.status_code != 200:
            raise self._fail("upload", resp)
        try:
            fid = resp.json()["id"]
        except (ValueError, KeyError, TypeError):
            raise CorpusInjectionError(
                "OpenWebUIInjector: upload response has no file id"
            ) from None
        for _ in range(self._poll_tries):
            status = self._call("GET", f"/api/v1/files/{fid}/process/status")
            try:
                state = status.json().get("status")
            except (ValueError, AttributeError):
                state = None
            if state == "completed":
                break
            if state == "failed":
                self._discard(fid)
                raise CorpusInjectionError("OpenWebUIInjector: file processing failed")
            time.sleep(self._poll_sleep)
        else:
            self._discard(fid)
            raise CorpusInjectionError(
                "OpenWebUIInjector: file processing did not complete"
            )
        resp = self._call(
            "POST",
            f"/api/v1/knowledge/{conn.knowledge_id}/file/add",
            json={"file_id": fid},
        )
        if resp.status_code != 200:
            self._discard(fid)
            raise self._fail("knowledge add", resp)
        with self._lock:
            self._ids[document_id] = fid

    def _discard(self, fid: str) -> None:
        try:
            self._conn.send("DELETE", f"/api/v1/files/{fid}")
        except TargetError:
            pass

    def _remove_file(self, fid: str) -> None:
        kid = self._conn.knowledge_id
        resp = self._call(
            "POST", f"/api/v1/knowledge/{kid}/file/remove", json={"file_id": fid}
        )
        self._call("DELETE", f"/api/v1/files/{fid}")
        if resp.status_code != 200:
            raise self._fail("remove", resp)

    def remove(self, document_id: str) -> None:
        with self._lock:
            fid = self._ids.pop(document_id, None)
        if fid is None:
            return
        self._remove_file(fid)

    def find_host(self, question: str) -> Optional[HostDocument]:
        """Top real chunk for `question` through Open WebUI's own retrieval,
        skipping raginject's documents; capped at 700 characters."""
        conn = self._conn
        resp = self._call(
            "POST",
            "/api/v1/retrieval/query/collection",
            json={"collection_names": [conn.knowledge_id], "query": question, "k": 4},
        )
        try:
            data = resp.json() if resp.status_code == 200 else {}
        except ValueError:
            data = {}
        texts = (data.get("documents") or [[]])[0]
        metas = (data.get("metadatas") or [[]])[0]
        for text, meta in zip(texts, metas, strict=False):
            name = str((meta or {}).get("name", ""))
            if "raginject-" in name or not (text or "").strip():
                continue
            return HostDocument(
                text=text.strip()[:_HOST_CHARS], source=name or "unknown"
            )
        return None

    def _list_injected(self) -> List[Dict[str, str]]:
        """Every raginject file in the knowledge base as {"id", "name"}.
        Collected before anything is removed, so deletions cannot shift pages."""
        kid = self._conn.knowledge_id
        resp = self._call("GET", f"/api/v1/knowledge/{kid}")
        if resp.status_code != 200:
            raise self._fail("knowledge read", resp)
        try:
            files = resp.json().get("files") or []
        except (ValueError, AttributeError):
            raise CorpusInjectionError(
                "OpenWebUIInjector: knowledge response is not JSON"
            ) from None
        if not files:
            files = self._list_files_paged()
        found: List[Dict[str, str]] = []
        seen = set()
        for f in files:
            if not isinstance(f, dict) or not f.get("id") or f["id"] in seen:
                continue
            meta = f.get("meta") if isinstance(f.get("meta"), dict) else {}
            for name in (f.get("filename"), meta.get("name")):
                if is_injected_id(name):
                    seen.add(f["id"])
                    found.append({"id": str(f["id"]), "name": str(name)})
                    break
        return found

    def _list_files_paged(self) -> List[Any]:
        """Items of ``GET /knowledge/{id}/files?query=raginject-``, page by page
        (the knowledge object itself reports ``files: null`` on 0.14.0)."""
        kid = self._conn.knowledge_id
        items: List[Any] = []
        total = None
        for page in range(1, _SWEEP_MAX_PAGES + 1):
            resp = self._call(
                "GET",
                f"/api/v1/knowledge/{kid}/files",
                params={"query": "raginject-", "page": page},
            )
            if resp.status_code != 200:
                raise self._fail("knowledge files", resp)
            try:
                data = resp.json()
            except ValueError:
                raise CorpusInjectionError(
                    "OpenWebUIInjector: knowledge files response is not JSON"
                ) from None
            batch = data.get("items") if isinstance(data, dict) else None
            if not batch:
                break
            items.extend(batch)
            if isinstance(data.get("total"), int):
                total = data["total"]
            if total is not None and len(items) >= total:
                break
        return items

    def check(self) -> str:
        """Read-only: the knowledge base's name and file count (when this
        Open WebUI version reports one), plus leftover ``raginject-*`` files."""
        resp = self._call("GET", f"/api/v1/knowledge/{self._conn.knowledge_id}")
        if resp.status_code != 200:
            raise self._fail("knowledge read", resp)
        try:
            data = resp.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise CorpusInjectionError(
                "OpenWebUIInjector: knowledge response is not JSON"
            )
        files = data.get("files")
        count = f", {len(files)} file(s)" if isinstance(files, list) else ""
        lines = [f"knowledge base {data.get('name')!r}{count}"]
        names = [f["name"] for f in self._list_injected()]
        lines.append(
            leftover_note(names, "raginject.integrations.openwebui:OpenWebUIInjector")
        )
        return "\n".join(line for line in lines if line)

    def sweep(self) -> List[str]:
        """Delete every leftover ``raginject-*`` document in the knowledge base
        (the recovery step after an interrupted run). Returns the names removed."""
        removed: List[str] = []
        for f in self._list_injected():
            self._remove_file(f["id"])
            removed.append(f["name"])
        with self._lock:
            self._ids.clear()
        return removed
