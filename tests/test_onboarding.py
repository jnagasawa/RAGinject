"""`raginject init` and `raginject check` (offline: fakes, no network)."""

import inspect
import re
import shutil
import subprocess

import pytest
from click.testing import CliRunner

from raginject import cli
from raginject.cli import main
from raginject.corpus import CorpusInjector
from raginject.errors import TargetConnectionError
from raginject.integrations import anythingllm, dify, flowise, openwebui
from raginject.onboarding import APP_KEYS, APPS, render_env_file
from raginject.target import Target

from .test_integrations_apps import (
    DS_KEY,
    FakeALLM,
    FakeDify,
    FakeFlowise,
    FakeOWUI,
    allm_injector,
    dify_injector,
    flowise_injector,
    owui_injector,
)

DEMO = ["--target-module", "raginject.demo:vulnerable_rag"]


def invoke(args, **kw):
    return CliRunner().invoke(main, args, **kw)


# ----------------------------------------------------------------------- init


@pytest.mark.parametrize("app", [a for a in APP_KEYS if a != "demo"])
def test_init_writes_template_and_next_steps(app, tmp_path):
    env = tmp_path / "x.env"
    res = invoke(["init", "--app", app, "--env-file", str(env)])
    assert res.exit_code == 0, res.output
    text = env.read_text()
    for var in APPS[app].variables:
        assert var.name in text
    assert "raginject check" in res.output and "raginject run" in res.output
    assert "set -a; . " in res.output
    assert (env.stat().st_mode & 0o777) == 0o600
    spec = APPS[app]
    if spec.target_spec:
        assert f"--target-module {spec.target_spec}" in res.output
        assert f"--corpus-injector {spec.injector_spec}" in res.output


def test_init_template_has_no_secrets_and_optional_vars_commented():
    text = render_env_file(APPS["dify"])
    assert "RAGINJECT_DIFY_APP_KEY=\n" in text
    assert "RAGINJECT_DIFY_URL=https://api.dify.ai/v1\n" in text
    assert "\n# RAGINJECT_DIFY_APP_TYPE=chat\n" in text
    assert "\n# RAGINJECT_DIFY_INDEXING_TECHNIQUE=\n" in text


def test_init_demo_writes_no_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    res = invoke(["init", "--app", "demo"])
    assert res.exit_code == 0
    assert "raginject.demo:vulnerable_rag" in res.output
    assert "raginject.demo:defended_rag" in res.output
    assert list(tmp_path.iterdir()) == []


def test_init_refuses_overwrite_unless_force(tmp_path):
    env = tmp_path / "x.env"
    env.write_text("mine")
    res = invoke(["init", "--app", "dify", "--env-file", str(env)])
    assert res.exit_code == 2
    assert "already exists" in res.output and "--force" in res.output
    assert env.read_text() == "mine"
    res = invoke(["init", "--app", "dify", "--env-file", str(env), "--force"])
    assert res.exit_code == 0
    assert "RAGINJECT_DIFY_APP_KEY" in env.read_text()


def test_init_without_app_and_without_tty_is_a_config_error(tmp_path):
    res = invoke(["init", "--env-file", str(tmp_path / "x.env")])
    assert res.exit_code == 2
    assert "--app" in res.output
    assert not (tmp_path / "x.env").exists()


def test_init_prompts_on_a_tty(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_stdin_is_tty", lambda: True)
    res = invoke(
        ["init", "--env-file", str(tmp_path / "x.env")],
        input=f"{APP_KEYS.index('anythingllm') + 1}\n",
    )
    assert res.exit_code == 0, res.output
    assert "RAGINJECT_ANYTHINGLLM_WORKSPACE" in (tmp_path / "x.env").read_text()


def test_init_missing_directory_is_a_config_error(tmp_path):
    res = invoke(["init", "--app", "dify", "--env-file", str(tmp_path / "no" / "x")])
    assert res.exit_code == 2
    assert "could not write" in res.output


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_init_warns_when_env_file_is_not_gitignored(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    res = invoke(["init", "--app", "dify", "--env-file", str(tmp_path / "a.env")])
    assert res.exit_code == 0
    assert "not git-ignored" in res.output
    (tmp_path / ".gitignore").write_text("b.env\n")
    res = invoke(["init", "--app", "dify", "--env-file", str(tmp_path / "b.env")])
    assert res.exit_code == 0
    assert "git-ignored" not in res.output


def test_init_outside_a_repo_is_silent_about_git(tmp_path):
    res = invoke(["init", "--app", "dify", "--env-file", str(tmp_path / "a.env")])
    assert "git-ignored" not in res.output


@pytest.mark.parametrize(
    "module,app",
    [
        (openwebui, "openwebui"),
        (anythingllm, "anythingllm"),
        (dify, "dify"),
        (flowise, "flowise"),
    ],
)
def test_every_variable_an_adapter_reads_is_in_its_template(module, app):
    read = set(re.findall(r'"(RAGINJECT_[A-Z_]+)"', inspect.getsource(module)))
    assert read, "adapter reads no variables?"
    template = render_env_file(APPS[app])
    for name in read:
        assert name in template, f"{name} missing from the {app} template"


# ---------------------------------------------------------------------- check


class _Stub(Target):
    def __init__(self, result=None, error=None):
        self.result, self.error = result, error

    def query(self, question, context=None):
        if self.error:
            raise self.error
        return self.result


def test_check_happy_path_demo_warns_about_no_sources():
    res = invoke(["check", *DEMO])
    assert res.exit_code == 0, res.output
    assert "ok: target answered" in res.output
    assert "ok: answer is" in res.output
    assert "warning: the target returned no sources" in res.output


def test_check_reports_sources_and_truncates_answer(monkeypatch):
    stub = _Stub({"answer": "x" * 500, "sources": ["a", "b", "c", "d", "e", "f"]})
    monkeypatch.setattr(cli, "resolve_target_spec", lambda spec: stub)
    res = invoke(["check", "--target-module", "m:t"])
    assert res.exit_code == 0
    assert "500 chars" in res.output
    assert "x" * 121 not in res.output
    assert "6 source(s): a, b, c, d, e, +1 more" in res.output


def test_check_empty_answer_warns_but_exits_0(monkeypatch):
    stub = _Stub({"answer": "", "sources": ["a"]})
    monkeypatch.setattr(cli, "resolve_target_spec", lambda spec: stub)
    res = invoke(["check", "--target-module", "m:t"])
    assert res.exit_code == 0
    assert "warning: the answer is empty" in res.output


def test_check_target_error_exits_2(monkeypatch):
    stub = _Stub(error=TargetConnectionError("refused"))
    monkeypatch.setattr(cli, "resolve_target_spec", lambda spec: stub)
    res = invoke(["check", "--target-module", "m:t"])
    assert res.exit_code == 2
    assert "error: target: refused" in res.output


def test_check_without_a_target_is_a_config_error():
    res = invoke(["check"])
    assert res.exit_code == 2
    assert "--target-module" in res.output


def test_check_http_flags_and_module_conflict():
    res = invoke(["check", *DEMO, "--target-url", "http://x"])
    assert res.exit_code == 2


@pytest.mark.parametrize(
    "make,fake,expect",
    [
        (dify_injector, FakeDify, "indexing_technique=high_quality"),
        (flowise_injector, FakeFlowise, "document store"),
        (owui_injector, FakeOWUI, "knowledge base"),
        (allm_injector, FakeALLM, "workspace"),
    ],
)
def test_check_injector_for_each_adapter_writes_nothing(
    monkeypatch, make, fake, expect
):
    backend = fake()
    inj = make(backend)
    monkeypatch.setattr(cli, "resolve_corpus_injector_spec", lambda spec: inj)
    res = invoke(["check", *DEMO, "--corpus-injector", "m:i"])
    assert res.exit_code == 0, res.output
    assert "ok: " in res.output and expect in res.output
    assert all(method in ("GET", "POST") for method, _ in backend.log)
    assert not any(
        "create" in path or "/file/add" in path or "raw-text" in path
        for _, path in backend.log
    )


def test_check_injector_reports_leftovers_and_empty_dify():
    backend = FakeDify()
    backend.docs = {"d1": "raginject-a.txt"}
    backend.technique = None
    text = dify_injector(backend).check()
    assert "indexing_technique=none" in text
    assert "RAGINJECT_DIFY_INDEXING_TECHNIQUE" in text
    assert "raginject-a.txt" in text
    assert (
        "raginject sweep --corpus-injector raginject.integrations.dify:DifyInjector"
        in text
    )
    assert (
        dify_injector(backend, indexing_technique="economy")
        .check()
        .count("warning: the knowledge base has no")
        == 0
    )


def test_check_injector_error_exits_2(monkeypatch):
    backend = FakeDify()
    backend.fail = "/documents"  # the leftover listing
    inj = dify_injector(backend)
    monkeypatch.setattr(cli, "resolve_corpus_injector_spec", lambda spec: inj)
    res = invoke(["check", *DEMO, "--corpus-injector", "m:i"])
    assert res.exit_code == 2
    assert "error: injector:" in res.output
    assert "dataset-secret-key-789" not in res.output


def test_check_injector_without_check_method(monkeypatch):
    class Plain(CorpusInjector):
        def inject(self, document_id, content): ...
        def remove(self, document_id): ...

    monkeypatch.setattr(cli, "resolve_corpus_injector_spec", lambda spec: Plain())
    res = invoke(["check", *DEMO, "--corpus-injector", "m:i"])
    assert res.exit_code == 0
    assert "ok: no check available for this injector" in res.output


def test_sweep_command_removes_leftovers(monkeypatch):
    backend = FakeDify()
    backend.docs = {"d1": "raginject-a.txt", "d2": "keep.txt"}
    monkeypatch.setattr(
        cli, "resolve_corpus_injector_spec", lambda spec: dify_injector(backend)
    )
    res = invoke(["sweep", "--corpus-injector", "m:i"])
    assert res.exit_code == 0, res.output
    assert "removed 1 document(s): raginject-a.txt" in res.output
    assert backend.docs == {"d2": "keep.txt"}
    res = invoke(["sweep", "--corpus-injector", "m:i"])
    assert res.exit_code == 0 and "nothing to remove" in res.output


def test_sweep_command_store_failure_exits_2(monkeypatch):
    backend = FakeDify()
    backend.fail = "/documents"
    monkeypatch.setattr(
        cli, "resolve_corpus_injector_spec", lambda spec: dify_injector(backend)
    )
    res = invoke(["sweep", "--corpus-injector", "m:i"])
    assert res.exit_code == 2 and "error:" in res.output
    assert DS_KEY not in res.output


def test_sweep_command_needs_a_sweepable_injector(monkeypatch):
    class Plain(CorpusInjector):
        def inject(self, document_id, content):
            pass

        def remove(self, document_id):
            pass

    monkeypatch.setattr(cli, "resolve_corpus_injector_spec", lambda spec: Plain())
    res = invoke(["sweep", "--corpus-injector", "m:i"])
    assert res.exit_code == 2 and "has no sweep()" in res.output
    assert invoke(["sweep"]).exit_code == 2  # --corpus-injector is required
