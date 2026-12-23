"""Open WebUI and AnythingLLM adapters against httpx.MockTransport fakes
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
from raginject.integrations.openwebui import OpenWebUIInjector, OpenWebUITarget

KEY = "sk-secret-token-123"


def mock_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for k in list(__import__("os").environ):
        if k.startswith(("RAGINJECT_OPENWEBUI_", "RAGINJECT_ANYTHINGLLM_")):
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


# --------------------------------------------------------------- end to end


def test_descriptions_carry_no_secret():
    for obj in (
        owui_target(lambda r: httpx.Response(200)),
        owui_injector(lambda r: httpx.Response(200)),
        allm_target(lambda r: httpx.Response(200)),
        allm_injector(lambda r: httpx.Response(200)),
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
