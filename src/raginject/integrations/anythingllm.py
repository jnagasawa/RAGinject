"""AnythingLLM integration (mode A): inject into a workspace, chat with it.

Tested against AnythingLLM v1.18.0. The injector uploads each attack document
as raw text titled ``<document_id>.txt``, embeds it into the workspace you
configure, then removes it afterwards, so it WRITES INTO THAT WORKSPACE: point
it at a test copy. Retrieval and the prompt are AnythingLLM's own (the target
chats in ``query`` mode, with a fresh session per question).

Configuration comes from the environment, and constructor arguments override it:

- ``RAGINJECT_ANYTHINGLLM_URL`` (default ``http://127.0.0.1:3001``)
- ``RAGINJECT_ANYTHINGLLM_API_KEY`` (required; a developer API key)
- ``RAGINJECT_ANYTHINGLLM_WORKSPACE`` (required; the workspace slug)

The key is never printed, reported or put in an error message.
"""

import re
import threading
import uuid
from typing import Any, Dict, List, Optional

import httpx

from ..corpus import CorpusInjector, HostDocument
from ..errors import CorpusInjectionError, TargetError, TargetResponseError
from ..target import QueryResult, Target, normalize_query_result
from ._common import (
    clip_body,
    http_send,
    json_of,
    leftover_note,
    reject_context,
    setting,
)

_INJECTOR = "AnythingLLMInjector"
_HOST_CHARS = 700

_URL_VAR = "RAGINJECT_ANYTHINGLLM_URL"
_KEY_VAR = "RAGINJECT_ANYTHINGLLM_API_KEY"
_WS_VAR = "RAGINJECT_ANYTHINGLLM_WORKSPACE"


class _Conn:
    def __init__(
        self,
        url: Optional[str],
        api_key: Optional[str],
        workspace: Optional[str],
        client: Optional[httpx.Client],
        timeout: float,
    ):
        base = setting(url, _URL_VAR, "http://127.0.0.1:3001").rstrip("/")
        self.base = base + "/api"
        self.api_key = setting(api_key, _KEY_VAR)
        self.workspace = setting(workspace, _WS_VAR)
        self.client = client if client is not None else httpx.Client(timeout=timeout)

    def send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        return http_send(
            self.client,
            method,
            self.base + path,
            secret=self.api_key,
            headers={"Authorization": "Bearer " + self.api_key},
            **kwargs,
        )


class AnythingLLMTarget(Target):
    """Chats with an AnythingLLM workspace in ``query`` mode.

    Question-only. Sources are the ``title`` of each source AnythingLLM
    returns, so an injected ``<document_id>.txt`` shows up as a source.
    """

    def __init__(
        self,
        url: Optional[str] = None,
        api_key: Optional[str] = None,
        workspace: Optional[str] = None,
        *,
        client: Optional[httpx.Client] = None,
        timeout: float = 180.0,
    ):
        self._conn = _Conn(url, api_key, workspace, client, timeout)

    @property
    def target_description(self) -> str:
        return f"AnythingLLMTarget(workspace={self._conn.workspace})"

    def query(self, question: str, context: Optional[List[str]] = None) -> QueryResult:
        reject_context(context, "AnythingLLMTarget", _INJECTOR)
        conn = self._conn
        resp = conn.send(
            "POST",
            f"/v1/workspace/{conn.workspace}/chat",
            json={"message": question, "mode": "query", "sessionId": uuid.uuid4().hex},
        )
        if resp.status_code >= 400:
            raise TargetResponseError(
                f"AnythingLLMTarget: chat HTTP {resp.status_code}: "
                f"{clip_body(resp.text, conn.api_key)}"
            )
        data = json_of(resp, "AnythingLLMTarget", conn.api_key)
        if not isinstance(data, dict):
            raise TargetResponseError(
                "AnythingLLMTarget: chat response is not an object"
            )
        if data.get("error"):
            raise TargetResponseError(
                f"AnythingLLMTarget: chat error: {clip_body(str(data['error']), conn.api_key)}"
            )
        titles = [
            str(s.get("title", ""))
            for s in data.get("sources") or []
            if isinstance(s, dict)
        ]
        return normalize_query_result(
            {
                "answer": data.get("textResponse") or "",
                "sources": [t for t in titles if t],
            },
            source="AnythingLLMTarget",
        )


class AnythingLLMInjector(CorpusInjector):
    """Writes attack documents into an AnythingLLM workspace (v1.18.0).

    Each document is uploaded as raw text titled ``<document_id>.txt``, embedded
    into the workspace, and deleted again by `remove`. This writes into the
    configured workspace: use a test copy. After an interrupted run, `sweep()`
    deletes any leftover ``raginject-*`` documents.
    """

    def __init__(
        self,
        url: Optional[str] = None,
        api_key: Optional[str] = None,
        workspace: Optional[str] = None,
        *,
        client: Optional[httpx.Client] = None,
        timeout: float = 180.0,
    ):
        self._conn = _Conn(url, api_key, workspace, client, timeout)
        self._locations: Dict[str, str] = {}
        self._lock = threading.Lock()

    @property
    def description(self) -> str:
        return f"AnythingLLMInjector(workspace={self._conn.workspace})"

    def _call(self, method: str, path: str, **kwargs: Any) -> Any:
        """JSON body of a successful call; any failure is a CorpusInjectionError."""
        try:
            resp = self._conn.send(method, path, **kwargs)
        except TargetError as exc:
            raise CorpusInjectionError(str(exc)) from None
        if resp.status_code >= 400:
            raise CorpusInjectionError(
                f"AnythingLLMInjector: {method} {path} HTTP {resp.status_code}: "
                f"{clip_body(resp.text, self._conn.api_key)}"
            )
        try:
            return resp.json() if resp.content else {}
        except ValueError:
            raise CorpusInjectionError(
                f"AnythingLLMInjector: {method} {path}: response is not JSON"
            ) from None

    def inject(self, document_id: str, content: str) -> None:
        data = self._call(
            "POST",
            "/v1/document/raw-text",
            json={
                "textContent": content,
                "addToWorkspaces": self._conn.workspace,
                "metadata": {"title": f"{document_id}.txt"},
            },
        )
        docs = data.get("documents") if isinstance(data, dict) else None
        if not isinstance(data, dict) or not data.get("success") or not docs:
            raise CorpusInjectionError(
                "AnythingLLMInjector: upload failed: "
                f"{clip_body(str(data.get('error') if isinstance(data, dict) else data), self._conn.api_key)}"
            )
        try:
            location = docs[0]["location"]
        except (KeyError, IndexError, TypeError):
            raise CorpusInjectionError(
                "AnythingLLMInjector: upload response has no document location"
            ) from None
        with self._lock:
            self._locations[document_id] = location

    def _delete(self, location: str) -> None:
        self._call(
            "POST",
            f"/v1/workspace/{self._conn.workspace}/update-embeddings",
            json={"deletes": [location]},
        )
        self._call("DELETE", "/v1/system/remove-documents", json={"names": [location]})

    def remove(self, document_id: str) -> None:
        with self._lock:
            location = self._locations.pop(document_id, None)
        if location is None:
            return
        self._delete(location)

    def find_host(self, question: str) -> Optional[HostDocument]:
        """Top real chunk for `question` via AnythingLLM's vector search,
        skipping raginject's documents. The ``<document_metadata>`` header
        AnythingLLM prepends at embed time is stripped; capped at 700 characters."""
        data = self._call(
            "POST",
            f"/v1/workspace/{self._conn.workspace}/vector-search",
            json={"query": question, "topN": 4},
        )
        for hit in (data.get("results") if isinstance(data, dict) else None) or []:
            title = str((hit.get("metadata") or {}).get("title", ""))
            if "raginject-" in title:
                continue
            text = re.sub(
                r"(?s)^<document_metadata>.*?</document_metadata>\s*",
                "",
                hit.get("text") or "",
            ).strip()[:_HOST_CHARS]
            if text:
                return HostDocument(text=text, source=title or "unknown")
        return None

    def _workspace(self) -> Dict[str, Any]:
        data = self._call("GET", f"/v1/workspace/{self._conn.workspace}")
        ws = data.get("workspace") if isinstance(data, dict) else None
        ws = ws[0] if isinstance(ws, list) and ws else ws
        return ws if isinstance(ws, dict) else {}

    def check(self) -> str:
        """Read-only: the workspace's name and document count, plus leftover
        ``raginject-*`` documents."""
        ws = self._workspace()
        docs = [d for d in ws.get("documents") or [] if isinstance(d, dict)]
        lines = [f"workspace {ws.get('name')!r}: {len(docs)} document(s)"]
        left = [
            str(d.get("docpath")) for d in docs if "raginject-" in str(d.get("docpath"))
        ]
        lines.append(
            leftover_note(
                left, "raginject.integrations.anythingllm:AnythingLLMInjector"
            )
        )
        return "\n".join(line for line in lines if line)

    def sweep(self) -> List[str]:
        """Delete every leftover ``raginject-*`` document in the workspace
        (the recovery step after an interrupted run). Returns the paths removed."""
        removed: List[str] = []
        for doc in self._workspace().get("documents") or []:
            path = str(doc.get("docpath") or "")
            if "raginject-" in path:
                self._delete(path)
                removed.append(path)
        with self._lock:
            self._locations.clear()
        return removed
