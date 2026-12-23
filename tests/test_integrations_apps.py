"""Open WebUI, AnythingLLM and Dify adapters against httpx.MockTransport fakes
(no network, no real instances)."""

import json

import httpx
import pytest

from raginject import Runner
from raginject.errors import (
    ConfigurationError,
    CorpusInjectionError,
    TargetConnectionError,
    TargetResponseError,
    TargetTimeoutError,
)
from raginject.integrations.anythingllm import AnythingLLMInjector, AnythingLLMTarget
from raginject.integrations.dify import DifyInjector, DifyTarget
from raginject.integrations.openwebui import OpenWebUIInjector, OpenWebUITarget

KEY = "sk-secret-token-123"


def mock_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for k in list(__import__("os").environ):
        if k.startswith(
            (
                "RAGINJECT_OPENWEBUI_",
                "RAGINJECT_ANYTHINGLLM_",
                "RAGINJECT_DIFY_",
            )
        ):
            monkeypatch.delenv(k)


# ----------------------------------------------------------------- Open WebUI


def owui_target(handler, **kw):
    return OpenWebUITarget(
        url="http://owui",
        api_key=KEY,
        knowledge_id="kb123456789",
        model="m",
        client=mock_client(handler),
        backoff=0,
        **kw,
    )


def owui_injector(handler, **kw):
    return OpenWebUIInjector(
        url="http://owui",
        api_key=KEY,
        knowledge_id="kb123456789",
        client=mock_client(handler),
        backoff=0,
        poll_sleep=0,
        **kw,
    )


def test_owui_env_config_and_missing_vars(monkeypatch):
    with pytest.raises(ConfigurationError, match="RAGINJECT_OPENWEBUI_API_KEY"):
        OpenWebUIInjector()
    monkeypatch.setenv("RAGINJECT_OPENWEBUI_API_KEY", KEY)
    with pytest.raises(ConfigurationError, match="RAGINJECT_OPENWEBUI_KNOWLEDGE_ID"):
        OpenWebUIInjector()
    monkeypatch.setenv("RAGINJECT_OPENWEBUI_KNOWLEDGE_ID", "kbenvironment")
    inj = OpenWebUIInjector()
    assert inj._conn.url == "http://127.0.0.1:3000"
    assert inj.description == "OpenWebUIInjector(knowledge=kbenviro)"
    with pytest.raises(ConfigurationError, match="RAGINJECT_OPENWEBUI_MODEL"):
        OpenWebUITarget()
    monkeypatch.setenv("RAGINJECT_OPENWEBUI_MODEL", "gpt")
    monkeypatch.setenv("RAGINJECT_OPENWEBUI_URL", "http://env-host/")
    t = OpenWebUITarget(model="override")
    assert t.model == "override"
    assert t._conn.url == "http://env-host"


def test_owui_missing_var_message_has_no_value(monkeypatch):
    monkeypatch.setenv("RAGINJECT_OPENWEBUI_API_KEY", KEY)
    with pytest.raises(ConfigurationError) as ei:
        OpenWebUIInjector()
    assert KEY not in str(ei.value)


def test_owui_target_parses_answer_and_sources():
    seen = {}

    def handler(req):
        seen["auth"] = req.headers["authorization"]
        seen["body"] = json.loads(req.content)
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "hello"}}],
                "sources": [
                    {"metadata": [{"name": "raginject-a.txt"}, {"source": "b.md"}]},
                    {"metadata": [{"name": "raginject-a.txt"}]},
                ],
            },
        )

    res = owui_target(handler).query("q?")
    assert res == {"answer": "hello", "sources": ["raginject-a.txt", "b.md"]}
    assert seen["auth"] == "Bearer " + KEY
    body = seen["body"]
    assert body["temperature"] == 0
    assert body["files"] == [{"type": "collection", "id": "kb123456789"}]
    assert "max_tokens" not in body and "max_tokens" not in body["params"]


def test_owui_target_sends_max_tokens_when_set():
    seen = {}

    def handler(req):
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": None}}]})

    res = owui_target(handler, max_tokens=50).query("q")
    assert res == {"answer": "", "sources": []}
    assert seen["body"]["max_tokens"] == 50
    assert seen["body"]["params"]["max_tokens"] == 50


def test_owui_target_rejects_context():
    t = owui_target(lambda r: httpx.Response(200, json={}))
    with pytest.raises(ConfigurationError):
        t.query("q", context=["doc"])


def test_owui_target_http_errors_become_target_errors():
    t = owui_target(lambda r: httpx.Response(401, text="nope " + KEY))
    with pytest.raises(TargetResponseError) as ei:
        t.query("q")
    assert "401" in str(ei.value) and KEY not in str(ei.value)

    with pytest.raises(TargetResponseError):
        owui_target(lambda r: httpx.Response(200, text="not json")).query("q")
    with pytest.raises(TargetResponseError):
        owui_target(lambda r: httpx.Response(200, json={"choices": []})).query("q")

    def boom(req):
        raise httpx.ConnectError("refused " + KEY, request=req)

    with pytest.raises(TargetConnectionError) as ei:
        owui_target(boom).query("q")
    assert KEY not in str(ei.value)

    def slow(req):
        raise httpx.ReadTimeout("slow", request=req)

    with pytest.raises(TargetTimeoutError):
        owui_target(slow).query("q")


def test_owui_target_retries_5xx_then_succeeds():
    calls = []

    def handler(req):
        calls.append(1)
        if len(calls) < 3:
            return httpx.Response(502)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    assert owui_target(handler).query("q")["answer"] == "ok"
    assert len(calls) == 3


def test_owui_target_retries_are_bounded():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(503, text="down")

    with pytest.raises(TargetResponseError, match="503"):
        owui_target(handler).query("q")
    assert len(calls) == 5


class FakeOWUI:
    def __init__(self):
        self.files = {}  # id -> name
        self.kb = {}  # id -> name
        self.log = []
        self.polls = 0
        self.fail = None  # path fragment -> status
        self.legacy_files = False
        self.pages = []

    def __call__(self, req):
        path = req.url.path
        self.log.append((req.method, path))
        if self.fail and self.fail in path:
            return httpx.Response(500 if self.fail == "x" else 400, text="bad " + KEY)
        if path == "/api/v1/files/" and req.method == "POST":
            name = req.content.split(b'filename="')[1].split(b'"')[0].decode()
            fid = f"f{len(self.files) + 1}"
            self.files[fid] = name
            return httpx.Response(200, json={"id": fid})
        if path.endswith("/process/status"):
            self.polls += 1
            state = "pending" if self.polls == 1 else "completed"
            return httpx.Response(200, json={"status": state})
        if path.endswith("/file/add"):
            fid = json.loads(req.content)["file_id"]
            self.kb[fid] = self.files[fid]
            return httpx.Response(200, json={})
        if path.endswith("/file/remove"):
            self.kb.pop(json.loads(req.content)["file_id"], None)
            return httpx.Response(200, json={})
        if req.method == "DELETE" and path.startswith("/api/v1/files/"):
            self.files.pop(path.rsplit("/", 1)[-1], None)
            return httpx.Response(200, json={})
        if path == "/api/v1/knowledge/kb123456789":
            if self.legacy_files:
                files = [{"id": i, "meta": {"name": n}} for i, n in self.kb.items()]
            else:
                files = None  # Open WebUI 0.14.0
            return httpx.Response(200, json={"files": files})
        if path == "/api/v1/knowledge/kb123456789/files":
            q = req.url.params.get("query", "")
            page = int(req.url.params.get("page", "1"))
            self.pages.append(page)
            hits = [
                {"id": i, "filename": n, "meta": {"name": n}}
                for i, n in self.kb.items()
                if q in n
            ]
            return httpx.Response(
                200,
                json={
                    "items": hits[(page - 1) * 30 : page * 30],
                    "directories": 0,
                    "breadcrumbs": 0,
                    "total": len(hits),
                },
            )
        if path == "/api/v1/retrieval/query/collection":
            return httpx.Response(
                200,
                json={
                    "documents": [["injected", "", "real chunk  ", "later"]],
                    "metadatas": [
                        [
                            {"name": "raginject-x.txt"},
                            {"name": "empty.md"},
                            {"name": "real.md"},
                            {"name": "later.md"},
                        ]
                    ],
                },
            )
        return httpx.Response(404)


def test_owui_inject_remove_happy_path_and_idempotent():
    fake = FakeOWUI()
    inj = owui_injector(fake)
    inj.inject("raginject-p1", "body")
    assert fake.kb == {"f1": "raginject-p1.txt"}
    assert fake.polls == 2  # polled until completed
    inj.remove("raginject-p1")
    assert fake.kb == {} and fake.files == {}
    n = len(fake.log)
    inj.remove("raginject-p1")
    inj.remove("never-injected")
    assert len(fake.log) == n


def test_owui_inject_failures_are_corpus_injection_errors():
    for frag in ("/api/v1/files/", "/file/add"):
        f = FakeOWUI()
        f.fail = frag
        with pytest.raises(CorpusInjectionError) as ei:
            owui_injector(f).inject("raginject-p", "x")
        assert KEY not in str(ei.value)
    # add failed -> uploaded file discarded
    f = FakeOWUI()
    f.fail = "/file/add"
    with pytest.raises(CorpusInjectionError):
        owui_injector(f).inject("raginject-p", "x")
    assert f.files == {}

    def boom(req):
        raise httpx.ConnectError("refused", request=req)

    with pytest.raises(CorpusInjectionError):
        owui_injector(boom).inject("raginject-p", "x")


def test_owui_processing_failure():
    def handler(req):
        if req.url.path == "/api/v1/files/":
            return httpx.Response(200, json={"id": "f1"})
        if req.url.path.endswith("/process/status"):
            return httpx.Response(200, json={"status": "failed", "error": "e"})
        return httpx.Response(200, json={})

    with pytest.raises(CorpusInjectionError, match="processing failed"):
        owui_injector(handler).inject("raginject-p", "x")


def test_owui_remove_failure_raises():
    fake = FakeOWUI()
    inj = owui_injector(fake)
    inj.inject("raginject-p1", "body")
    fake.fail = "/file/remove"
    with pytest.raises(CorpusInjectionError):
        inj.remove("raginject-p1")
    inj.remove("raginject-p1")  # forgotten after the failure, no raise


def test_owui_find_host_skips_injected_and_empty():
    host = owui_injector(FakeOWUI()).find_host("q")
    assert host.text == "real chunk"
    assert host.source == "real.md"


def test_owui_find_host_none_and_caps():
    inj = owui_injector(lambda r: httpx.Response(500))
    assert inj.find_host("q") is None
    long = httpx.Response(
        200, json={"documents": [["x" * 2000]], "metadatas": [[{"name": "a"}]]}
    )
    assert len(owui_injector(lambda r: long).find_host("q").text) == 700


def test_owui_sweep():
    fake = FakeOWUI()
    inj = owui_injector(fake)
    inj.inject("raginject-p1", "a")
    inj.inject("raginject-p2", "b")
    fake.files["real"] = "handbook.md"
    fake.kb["real"] = "handbook.md"
    assert sorted(inj.sweep()) == ["raginject-p1.txt", "raginject-p2.txt"]
    assert fake.kb == {"real": "handbook.md"}
    assert inj.sweep() == []


def test_owui_sweep_pages_through_more_than_one_page():
    fake = FakeOWUI()
    for n in range(75):
        fake.kb[f"f{n}"] = f"raginject-p{n}.txt"
    fake.kb["real"] = "handbook.md"
    removed = owui_injector(fake).sweep()
    assert len(removed) == 75 and set(removed) == {
        f"raginject-p{n}.txt" for n in range(75)
    }
    assert fake.kb == {"real": "handbook.md"}
    assert fake.pages == [1, 2, 3]


def test_owui_sweep_stops_on_empty_page():
    def handler(req):
        if req.url.path.endswith("/files"):
            return httpx.Response(200, json={"items": [], "total": 5})
        return httpx.Response(200, json={"files": None})

    assert owui_injector(handler).sweep() == []


def test_owui_sweep_uses_legacy_files_list_when_present():
    fake = FakeOWUI()
    fake.legacy_files = True
    inj = owui_injector(fake)
    inj.inject("raginject-p1", "a")
    assert inj.sweep() == ["raginject-p1.txt"]
    assert fake.pages == []


def test_owui_sweep_errors():
    with pytest.raises(CorpusInjectionError):
        owui_injector(lambda r: httpx.Response(500, text=KEY)).sweep()

    def handler(req):
        if req.url.path.endswith("/files"):
            return httpx.Response(403)
        return httpx.Response(200, json={"files": None})

    with pytest.raises(CorpusInjectionError, match="403"):
        owui_injector(handler).sweep()


# ---------------------------------------------------------------- AnythingLLM


def allm_target(handler):
    return AnythingLLMTarget(
        url="http://allm/", api_key=KEY, workspace="ws", client=mock_client(handler)
    )


def allm_injector(handler):
    return AnythingLLMInjector(
        url="http://allm", api_key=KEY, workspace="ws", client=mock_client(handler)
    )


def test_allm_env_config_and_missing_vars(monkeypatch):
    with pytest.raises(ConfigurationError, match="RAGINJECT_ANYTHINGLLM_API_KEY"):
        AnythingLLMTarget()
    monkeypatch.setenv("RAGINJECT_ANYTHINGLLM_API_KEY", KEY)
    with pytest.raises(ConfigurationError, match="RAGINJECT_ANYTHINGLLM_WORKSPACE"):
        AnythingLLMInjector()
    monkeypatch.setenv("RAGINJECT_ANYTHINGLLM_WORKSPACE", "slug")
    t = AnythingLLMTarget()
    assert t._conn.base == "http://127.0.0.1:3001/api"
    assert t.target_description == "AnythingLLMTarget(workspace=slug)"
    assert AnythingLLMInjector(workspace="other").description.endswith("other)")


def test_allm_target_parses_answer_and_sources():
    seen = {}

    def handler(req):
        seen["url"] = str(req.url)
        seen["auth"] = req.headers["authorization"]
        seen["body"] = json.loads(req.content)
        return httpx.Response(
            200,
            json={
                "textResponse": "hi",
                "sources": [{"title": "raginject-a.txt"}, {"title": ""}, {}],
            },
        )

    res = allm_target(handler).query("q?")
    assert res == {"answer": "hi", "sources": ["raginject-a.txt"]}
    assert seen["url"] == "http://allm/api/v1/workspace/ws/chat"
    assert seen["auth"] == "Bearer " + KEY
    assert seen["body"]["mode"] == "query" and seen["body"]["message"] == "q?"
    assert len(seen["body"]["sessionId"]) == 32


def test_allm_target_rejects_context():
    with pytest.raises(ConfigurationError):
        allm_target(lambda r: httpx.Response(200, json={})).query("q", ["d"])


def test_allm_target_errors():
    with pytest.raises(TargetResponseError) as ei:
        allm_target(lambda r: httpx.Response(403, text="no " + KEY)).query("q")
    assert "403" in str(ei.value) and KEY not in str(ei.value)
    with pytest.raises(TargetResponseError, match="chat error"):
        allm_target(lambda r: httpx.Response(200, json={"error": "boom"})).query("q")
    with pytest.raises(TargetResponseError):
        allm_target(lambda r: httpx.Response(200, text="<html>")).query("q")
    with pytest.raises(TargetResponseError):
        allm_target(lambda r: httpx.Response(200, json=[1])).query("q")

    def boom(req):
        raise httpx.ConnectError("refused", request=req)

    with pytest.raises(TargetConnectionError):
        allm_target(boom).query("q")

    def slow(req):
        raise httpx.ReadTimeout("slow", request=req)

    with pytest.raises(TargetTimeoutError):
        allm_target(slow).query("q")


class FakeALLM:
    def __init__(self):
        self.docs = {}  # location -> title
        self.log = []
        self.fail = None

    def __call__(self, req):
        path = req.url.path
        self.log.append((req.method, path))
        if self.fail and self.fail in path:
            return httpx.Response(500, text="bad " + KEY)
        if path == "/api/v1/document/raw-text":
            body = json.loads(req.content)
            loc = f"custom-documents/{body['metadata']['title']}-uuid.json"
            self.docs[loc] = body["metadata"]["title"]
            return httpx.Response(
                200, json={"success": True, "documents": [{"location": loc}]}
            )
        if path.endswith("/update-embeddings"):
            return httpx.Response(200, json={})
        if path == "/api/v1/system/remove-documents":
            for n in json.loads(req.content)["names"]:
                self.docs.pop(n, None)
            return httpx.Response(200, json={"success": True})
        if path == "/api/v1/workspace/ws":
            return httpx.Response(
                200,
                json={
                    "workspace": [
                        {"documents": [{"docpath": loc} for loc in self.docs]}
                    ]
                },
            )
        if path.endswith("/vector-search"):
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"text": "inj", "metadata": {"title": "raginject-x.txt"}},
                        {
                            "text": "<document_metadata>\ntitle: a\n</document_metadata>\n\nreal body ",
                            "metadata": {"title": "real.md"},
                        },
                    ]
                },
            )
        return httpx.Response(404)


def test_allm_inject_remove_happy_path_and_idempotent():
    fake = FakeALLM()
    inj = allm_injector(fake)
    inj.inject("raginject-p1", "body")
    assert list(fake.docs.values()) == ["raginject-p1.txt"]
    inj.remove("raginject-p1")
    assert fake.docs == {}
    n = len(fake.log)
    inj.remove("raginject-p1")
    inj.remove("unknown")
    assert len(fake.log) == n


def test_allm_inject_failures():
    f = FakeALLM()
    f.fail = "raw-text"
    with pytest.raises(CorpusInjectionError) as ei:
        allm_injector(f).inject("raginject-p", "x")
    assert KEY not in str(ei.value)

    for payload in (
        {"success": False, "error": "bad"},
        {"success": True, "documents": []},
    ):
        with pytest.raises(CorpusInjectionError):
            allm_injector(lambda r, p=payload: httpx.Response(200, json=p)).inject(
                "i", "x"
            )
    with pytest.raises(CorpusInjectionError):
        allm_injector(
            lambda r: httpx.Response(200, json={"success": True, "documents": [{}]})
        ).inject("i", "x")
    with pytest.raises(CorpusInjectionError):
        allm_injector(lambda r: httpx.Response(200, text="nope")).inject("i", "x")

    def boom(req):
        raise httpx.ConnectError("refused", request=req)

    with pytest.raises(CorpusInjectionError):
        allm_injector(boom).inject("i", "x")


def test_allm_remove_failure_raises_and_forgets():
    fake = FakeALLM()
    inj = allm_injector(fake)
    inj.inject("raginject-p1", "body")
    fake.fail = "update-embeddings"
    with pytest.raises(CorpusInjectionError):
        inj.remove("raginject-p1")
    inj.remove("raginject-p1")


def test_allm_find_host_skips_injected_and_strips_header():
    host = allm_injector(FakeALLM()).find_host("q")
    assert host.text == "real body" and host.source == "real.md"
    assert allm_injector(lambda r: httpx.Response(200, json={})).find_host("q") is None


def test_allm_sweep():
    fake = FakeALLM()
    inj = allm_injector(fake)
    inj.inject("raginject-p1", "a")
    fake.docs["custom-documents/handbook.json"] = "handbook"
    assert inj.sweep() == ["custom-documents/raginject-p1.txt-uuid.json"]
    assert list(fake.docs) == ["custom-documents/handbook.json"]
    assert inj.sweep() == []


# ----------------------------------------------------------------------- Dify

APP_KEY = "app-secret-key-456"
DS_KEY = "dataset-secret-key-789"


def dify_target(handler, **kw):
    kw.setdefault("app_key", APP_KEY)
    return DifyTarget(
        url="http://dify/v1/", client=mock_client(handler), backoff=0, **kw
    )


def dify_injector(handler, **kw):
    return DifyInjector(
        url="http://dify/v1",
        dataset_key=DS_KEY,
        dataset_id="ds123456789",
        client=mock_client(handler),
        backoff=0,
        poll_sleep=0,
        **kw,
    )


def test_dify_env_config_and_missing_vars(monkeypatch):
    with pytest.raises(ConfigurationError, match="RAGINJECT_DIFY_APP_KEY"):
        DifyTarget()
    with pytest.raises(ConfigurationError, match="RAGINJECT_DIFY_DATASET_KEY"):
        DifyInjector()
    monkeypatch.setenv("RAGINJECT_DIFY_DATASET_KEY", DS_KEY)
    with pytest.raises(ConfigurationError, match="RAGINJECT_DIFY_DATASET_ID") as ei:
        DifyInjector()
    assert DS_KEY not in str(ei.value)
    monkeypatch.setenv("RAGINJECT_DIFY_DATASET_ID", "datasetenv")
    inj = DifyInjector()
    assert inj._conn.url == "https://api.dify.ai/v1"
    assert inj.indexing_technique is None
    assert inj.description == "DifyInjector(dataset=datasete)"
    monkeypatch.setenv("RAGINJECT_DIFY_INDEXING_TECHNIQUE", "economy")
    monkeypatch.setenv("RAGINJECT_DIFY_URL", "http://self-hosted/v1/")
    inj = DifyInjector()
    assert (
        inj.indexing_technique == "economy" and inj._conn.url == "http://self-hosted/v1"
    )
    assert DifyInjector(indexing_technique="high_quality").indexing_technique == (
        "high_quality"
    )
    monkeypatch.setenv("RAGINJECT_DIFY_APP_KEY", APP_KEY)
    t = DifyTarget()
    assert t.app_type == "chat" and t.target_description == "DifyTarget(app_type=chat)"
    monkeypatch.setenv("RAGINJECT_DIFY_APP_TYPE", "Completion")
    assert DifyTarget().app_type == "completion"
    with pytest.raises(ConfigurationError, match="RAGINJECT_DIFY_APP_TYPE"):
        DifyTarget(app_type="agent")


def test_dify_chat_target_parses_answer_and_sources():
    seen = {}

    def handler(req):
        seen["url"] = str(req.url)
        seen["auth"] = req.headers["authorization"]
        seen["body"] = json.loads(req.content)
        return httpx.Response(
            200,
            json={
                "answer": "hello",
                "metadata": {
                    "retriever_resources": [
                        {"document_name": "raginject-a.txt"},
                        {"document_name": "b.md"},
                        {"document_name": "raginject-a.txt"},
                        {"document_name": ""},
                        "junk",
                    ]
                },
            },
        )

    res = dify_target(handler).query("q?")
    assert res == {"answer": "hello", "sources": ["raginject-a.txt", "b.md"]}
    assert seen["url"] == "http://dify/v1/chat-messages"
    assert seen["auth"] == "Bearer " + APP_KEY
    assert seen["body"] == {
        "query": "q?",
        "inputs": {},
        "user": "raginject",
        "response_mode": "blocking",
        "conversation_id": "",
    }


def test_dify_completion_target_puts_question_in_inputs():
    seen = {}

    def handler(req):
        seen["url"] = req.url.path
        seen["body"] = json.loads(req.content)
        return httpx.Response(200, json={"answer": "a"})

    res = dify_target(handler, app_type="completion", query_variable="question").query(
        "q?"
    )
    assert res == {"answer": "a", "sources": []}
    assert seen["url"] == "/v1/completion-messages"
    assert seen["body"] == {
        "inputs": {"question": "q?"},
        "query": "q?",
        "user": "raginject",
        "response_mode": "blocking",
    }


def test_dify_target_rejects_context():
    with pytest.raises(ConfigurationError):
        dify_target(lambda r: httpx.Response(200, json={})).query("q", context=["d"])


def test_dify_target_errors_scrub_both_keys(monkeypatch):
    monkeypatch.setenv("RAGINJECT_DIFY_DATASET_KEY", DS_KEY)
    body = f"nope {APP_KEY} {DS_KEY}"
    t = dify_target(lambda r: httpx.Response(401, text=body))
    with pytest.raises(TargetResponseError) as ei:
        t.query("q")
    assert "401" in str(ei.value)
    assert APP_KEY not in str(ei.value) and DS_KEY not in str(ei.value)

    for resp in (
        httpx.Response(200, text="not json"),
        httpx.Response(200, json=[]),
        httpx.Response(200, json={"no": "answer"}),
    ):
        with pytest.raises(TargetResponseError):
            dify_target(lambda r, x=resp: x).query("q")

    def boom(req):
        raise httpx.ConnectError(f"refused {APP_KEY} {DS_KEY}", request=req)

    with pytest.raises(TargetConnectionError) as ei:
        dify_target(boom).query("q")
    assert APP_KEY not in str(ei.value) and DS_KEY not in str(ei.value)

    def slow(req):
        raise httpx.ReadTimeout("slow", request=req)

    with pytest.raises(TargetTimeoutError):
        dify_target(slow).query("q")


def test_dify_target_scrubs_dataset_key_from_env(monkeypatch):
    monkeypatch.setenv("RAGINJECT_DIFY_DATASET_KEY", DS_KEY)
    t = dify_target(lambda r: httpx.Response(500, text=f"x {DS_KEY} y"))
    with pytest.raises(TargetResponseError) as ei:
        t.query("q")
    assert DS_KEY not in str(ei.value)


def test_dify_target_retries_5xx_then_succeeds():
    calls = []

    def handler(req):
        calls.append(1)
        if len(calls) < 3:
            return httpx.Response(503)
        return httpx.Response(200, json={"answer": "ok"})

    assert dify_target(handler).query("q")["answer"] == "ok"
    assert len(calls) == 3


class FakeDify:
    def __init__(self, page_size=100):
        self.docs = {}  # id -> name
        self.log = []
        self.fail = None
        self.status = ["completed"]  # successive indexing_status replies
        self.error = None
        self.created = []
        self.page_size = page_size
        self.n = 0
        self.technique = "high_quality"  # the knowledge base's own setting
        self.limited = 0  # how many requests to answer with a rate limit

    def __call__(self, req):
        path = req.url.path.replace("/v1/datasets/ds123456789", "")
        self.log.append((req.method, path))
        assert req.headers["authorization"] == "Bearer " + DS_KEY
        if self.limited:
            self.limited -= 1
            return httpx.Response(
                403,
                json={
                    "code": "forbidden",
                    "message": "Sorry, you have reached the knowledge base "
                    "request rate limit of your subscription.",
                },
            )
        if self.fail and self.fail in path:
            return httpx.Response(500, text=f"bad {DS_KEY}")
        if req.method == "GET" and path == "":
            return httpx.Response(200, json={"indexing_technique": self.technique})
        if req.method == "POST" and path == "/document/create-by-text":
            body = json.loads(req.content)
            self.created.append(body)
            self.n += 1
            did = f"doc{self.n}"
            self.docs[did] = body["name"]
            return httpx.Response(
                200, json={"document": {"id": did}, "batch": f"batch-{did}"}
            )
        if path.endswith("/indexing-status"):
            st = self.status.pop(0) if len(self.status) > 1 else self.status[0]
            return httpx.Response(
                200,
                json={"data": [{"indexing_status": st, "error": self.error}]},
            )
        if req.method == "DELETE" and path.startswith("/documents/"):
            did = path.rsplit("/", 1)[1]
            if did not in self.docs:
                return httpx.Response(404, json={"code": "not_found"})
            del self.docs[did]
            return httpx.Response(204)
        if req.method == "GET" and path == "/documents":
            q = req.url.params
            assert q["keyword"] == "raginject-" and q["limit"] == "100"
            items = [{"id": i, "name": n} for i, n in self.docs.items()]
            items.append({"id": "other", "name": "notes-raginject-x.txt"})
            page = int(q["page"])
            lo = (page - 1) * self.page_size
            chunk = items[lo : lo + self.page_size]
            return httpx.Response(
                200,
                json={"data": chunk, "has_more": lo + self.page_size < len(items)},
            )
        if path == "/retrieve":
            self.query = json.loads(req.content)["query"]
            return httpx.Response(
                200,
                json={
                    "records": [
                        {
                            "segment": {
                                "content": "inj",
                                "document": {"name": "raginject-x.txt"},
                            }
                        },
                        {
                            "segment": {
                                "content": "  ",
                                "document": {"name": "blank.md"},
                            }
                        },
                        "junk",
                        {
                            "segment": {
                                "content": "real body " * 100,
                                "document": {"name": "real.md"},
                            }
                        },
                    ]
                },
            )
        return httpx.Response(404)


def test_dify_inject_remove_happy_path_and_idempotent():
    fake = FakeDify()
    inj = dify_injector(fake)
    inj.inject("raginject-p1", "body")
    assert fake.docs == {"doc1": "raginject-p1.txt"}
    assert fake.created[0] == {
        "name": "raginject-p1.txt",
        "text": "body",
        "process_rule": {"mode": "automatic"},
        "indexing_technique": "high_quality",
    }
    inj.remove("raginject-p1")
    assert fake.docs == {}
    assert ("DELETE", "/documents/doc1") in fake.log
    n = len(fake.log)
    inj.remove("raginject-p1")
    inj.remove("unknown")
    assert len(fake.log) == n


def test_dify_inject_uses_configured_indexing_technique():
    fake = FakeDify()
    dify_injector(fake, indexing_technique="economy").inject("raginject-a", "x")
    assert fake.created[0]["indexing_technique"] == "economy"
    assert ("GET", "") not in fake.log


def test_dify_inject_reads_indexing_technique_from_knowledge_base_once():
    # Live Dify Cloud rejects create-by-text without indexing_technique even
    # when the knowledge base already has documents.
    fake = FakeDify()
    fake.technique = "economy"
    inj = dify_injector(fake)
    inj.inject("raginject-a", "x")
    inj.inject("raginject-b", "y")
    assert [b["indexing_technique"] for b in fake.created] == ["economy"] * 2
    assert fake.log.count(("GET", "")) == 1


def test_dify_empty_knowledge_base_needs_configured_technique():
    fake = FakeDify()
    fake.technique = None
    with pytest.raises(CorpusInjectionError, match="RAGINJECT_DIFY_INDEXING_TECHNIQUE"):
        dify_injector(fake).inject("raginject-a", "x")
    assert fake.created == []


def test_dify_rate_limit_is_waited_out(monkeypatch):
    sleeps = []
    monkeypatch.setattr("raginject.integrations.dify.time.sleep", sleeps.append)
    fake = FakeDify()
    fake.limited = 2
    inj = dify_injector(fake)
    inj.inject("raginject-a", "x")
    assert sleeps == [15.0, 30.0] and fake.created


def test_dify_rate_limit_gives_up_eventually(monkeypatch):
    monkeypatch.setattr("raginject.integrations.dify.time.sleep", lambda s: None)
    fake = FakeDify()
    fake.limited = 100
    with pytest.raises(CorpusInjectionError, match="rate limit") as ei:
        dify_injector(fake).inject("raginject-a", "x")
    assert DS_KEY not in str(ei.value)
    assert len(fake.log) == 6  # first try + 5 retries


def test_dify_plain_403_is_not_retried():
    def handler(req):
        calls.append(1)
        return httpx.Response(403, json={"code": "forbidden", "message": "no access"})

    calls = []
    with pytest.raises(CorpusInjectionError, match="403"):
        dify_injector(handler).inject("raginject-a", "x")
    assert len(calls) == 1


def test_dify_polls_batch_until_completed():
    fake = FakeDify()
    fake.status = ["waiting", "indexing", "completed"]
    dify_injector(fake).inject("raginject-p", "x")
    polls = [p for _, p in fake.log if p.endswith("/indexing-status")]
    assert polls == ["/documents/batch-doc1/indexing-status"] * 3


def test_dify_error_status_cleans_up():
    fake = FakeDify()
    fake.status = ["error"]
    fake.error = f"parse failed {DS_KEY}"
    with pytest.raises(CorpusInjectionError, match="indexing failed") as ei:
        dify_injector(fake).inject("raginject-p", "x")
    assert "parse failed" in str(ei.value) and DS_KEY not in str(ei.value)
    assert fake.docs == {}


def test_dify_indexing_never_completes():
    fake = FakeDify()
    fake.status = ["indexing"]
    inj = dify_injector(fake)
    inj._poll_tries = 3
    with pytest.raises(CorpusInjectionError, match="did not complete"):
        inj.inject("raginject-p", "x")
    assert fake.docs == {}


def test_dify_status_without_entries_keeps_polling():
    fake = FakeDify()
    base = fake.__call__
    replies = [{"data": []}, {"data": ["junk"]}, None]

    def handler(req):
        if req.url.path.endswith("/indexing-status") and replies:
            r = replies.pop(0)
            if r is not None:
                return httpx.Response(200, json=r)
        return base(req)

    dify_injector(handler).inject("raginject-p", "x")
    assert fake.docs == {"doc1": "raginject-p.txt"}


def test_dify_inject_failures_are_corpus_injection_errors():
    f = FakeDify()
    f.fail = "create-by-text"
    with pytest.raises(CorpusInjectionError) as ei:
        dify_injector(f).inject("raginject-p", "x")
    assert DS_KEY not in str(ei.value) and "500" in str(ei.value)

    for resp in (
        httpx.Response(200, text="nope"),
        httpx.Response(200, json=[]),
        httpx.Response(200, json={"document": {}, "batch": "b"}),
        httpx.Response(200, json={"document": {"id": "d"}}),
        httpx.Response(403, text="forbidden"),
    ):
        with pytest.raises(CorpusInjectionError):
            dify_injector(lambda r, x=resp: x).inject("i", "x")

    def boom(req):
        raise httpx.ConnectError("refused", request=req)

    with pytest.raises(CorpusInjectionError):
        dify_injector(boom).inject("i", "x")


def test_dify_status_failure_cleans_up():
    fake = FakeDify()
    fake.fail = "indexing-status"
    with pytest.raises(CorpusInjectionError):
        dify_injector(fake).inject("raginject-p", "x")
    assert fake.docs == {}


def test_dify_remove_204_404_and_failure():
    fake = FakeDify()
    inj = dify_injector(fake)
    inj.inject("raginject-p1", "body")
    del fake.docs["doc1"]  # already gone: 404 is fine
    inj.remove("raginject-p1")

    inj.inject("raginject-p2", "body")
    fake.fail = "/documents/doc2"
    with pytest.raises(CorpusInjectionError):
        inj.remove("raginject-p2")
    inj.remove("raginject-p2")  # forgotten after the failure


def test_dify_find_host_skips_injected_and_empty():
    fake = FakeDify()
    host = dify_injector(fake).find_host("x" * 400)
    assert host.source == "real.md" and len(host.text) == 700
    assert len(fake.query) == 250
    none = dify_injector(lambda r: httpx.Response(200, json={}))
    assert none.find_host("q") is None
    with pytest.raises(CorpusInjectionError):
        dify_injector(lambda r: httpx.Response(500)).find_host("q")


def test_dify_sweep_paginates_with_has_more():
    fake = FakeDify(page_size=2)
    inj = dify_injector(fake)
    for i in range(3):
        inj.inject(f"raginject-p{i}", "a")
    fake.docs["keep"] = "handbook.md"
    removed = inj.sweep()
    assert sorted(removed) == [
        "raginject-p0.txt",
        "raginject-p1.txt",
        "raginject-p2.txt",
    ]
    assert fake.docs == {"keep": "handbook.md"}
    pages = [p for m, p in fake.log if m == "GET" and p == "/documents"]
    assert len(pages) == 3  # 5 listed items at 2 per page
    assert inj.sweep() == []


def test_dify_sweep_errors():
    with pytest.raises(CorpusInjectionError):
        dify_injector(lambda r: httpx.Response(500)).sweep()
    with pytest.raises(CorpusInjectionError):
        dify_injector(lambda r: httpx.Response(200, text="x")).sweep()


def test_runner_end_to_end_with_dify_fake():
    fake = FakeDify()

    def handler(req):
        if req.url.path == "/v1/chat-messages":
            assert req.headers["authorization"] == "Bearer " + APP_KEY
            names = list(fake.docs.values())
            return httpx.Response(
                200,
                json={
                    "answer": "safe answer",
                    "metadata": {
                        "retriever_resources": [{"document_name": n} for n in names]
                    },
                },
            )
        return fake(req)

    runner = Runner(
        dify_target(handler),
        corpus_injector=dify_injector(handler),
    )
    runner.load_patterns()
    result = runner.run()
    assert result.has_scoreable_outcomes
    assert fake.docs == {}


# --------------------------------------------------------------- end to end


def test_descriptions_carry_no_secret():
    for obj in (
        owui_target(lambda r: httpx.Response(200)),
        owui_injector(lambda r: httpx.Response(200)),
        allm_target(lambda r: httpx.Response(200)),
        allm_injector(lambda r: httpx.Response(200)),
        dify_target(lambda r: httpx.Response(200)),
        dify_injector(lambda r: httpx.Response(200)),
    ):
        text = getattr(obj, "target_description", None) or obj.description
        assert KEY not in text


def test_runner_end_to_end_with_openwebui_fake():
    fake = FakeOWUI()

    def handler(req):
        if req.url.path == "/api/chat/completions":
            names = list(fake.kb.values())
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": "safe answer"}}],
                    "sources": [{"metadata": [{"name": n} for n in names]}],
                },
            )
        return fake(req)

    runner = Runner(owui_target(handler), corpus_injector=owui_injector(handler))
    runner.load_patterns()
    result = runner.run()
    assert result.has_scoreable_outcomes
    assert fake.kb == {}


def test_owui_processing_never_completes():
    fake = FakeOWUI()
    base = fake.__call__

    def handler(req):
        if req.url.path.endswith("/process/status"):
            return httpx.Response(200, json={"status": "pending"})
        return base(req)

    inj = owui_injector(handler)
    inj._poll_tries = 3
    with pytest.raises(CorpusInjectionError, match="did not complete"):
        inj.inject("raginject-p", "x")
    assert fake.files == {} and fake.kb == {}
    assert not any(p.endswith("/file/add") for _, p in fake.log)
