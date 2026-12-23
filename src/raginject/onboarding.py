"""Data and helpers behind `raginject init`: what each off-the-shelf app needs.

The table below is the only place that knows the per-app variable names,
where to find each value in the app's UI, and which adapter classes to pass
on the command line. Variable names are taken from the adapter modules'
constants so the template cannot drift from what the adapters read.
"""

import os
import shlex
import subprocess
from dataclasses import dataclass
from typing import List, Optional, Tuple

from .errors import ConfigurationError
from .integrations import anythingllm as _allm
from .integrations import dify as _dify
from .integrations import flowise as _flowise
from .integrations import openwebui as _owui


@dataclass(frozen=True)
class EnvVar:
    name: str
    comment: str
    default: str = ""
    optional: bool = False


@dataclass(frozen=True)
class AppSpec:
    key: str
    title: str
    variables: Tuple[EnvVar, ...] = ()
    target_spec: str = ""
    injector_spec: str = ""
    header: Tuple[str, ...] = ()
    notes: Tuple[str, ...] = ()


_NOTE_WRITES = (
    "The injector writes attack documents into the configured store and deletes "
    "them afterwards: point it at a test copy, not production data."
)

APPS = {
    "openwebui": AppSpec(
        key="openwebui",
        title="Open WebUI",
        variables=(
            EnvVar(
                _owui._URL_VAR,
                "Base URL of your Open WebUI.",
                default="http://127.0.0.1:3000",
            ),
            EnvVar(
                _owui._KEY_VAR,
                "Settings > Account > API keys (create or copy one).",
            ),
            EnvVar(
                _owui._KB_VAR,
                "Workspace > Knowledge > open the knowledge base; the id is the "
                "last part of the page URL.",
            ),
            EnvVar(
                _owui._MODEL_VAR,
                "Id of the model that answers (as shown in the model selector).",
            ),
        ),
        target_spec="raginject.integrations.openwebui:OpenWebUITarget",
        injector_spec="raginject.integrations.openwebui:OpenWebUIInjector",
        notes=(_NOTE_WRITES,),
    ),
    "anythingllm": AppSpec(
        key="anythingllm",
        title="AnythingLLM",
        variables=(
            EnvVar(
                _allm._URL_VAR,
                "Base URL of your AnythingLLM.",
                default="http://127.0.0.1:3001",
            ),
            EnvVar(
                _allm._KEY_VAR,
                "Settings > Developer API > Generate new API key.",
            ),
            EnvVar(
                _allm._WS_VAR,
                "Workspace slug: the last part of the workspace page URL "
                "(/workspace/<slug>).",
            ),
        ),
        target_spec="raginject.integrations.anythingllm:AnythingLLMTarget",
        injector_spec="raginject.integrations.anythingllm:AnythingLLMInjector",
        notes=(_NOTE_WRITES,),
    ),
    "dify": AppSpec(
        key="dify",
        title="Dify",
        variables=(
            EnvVar(
                _dify._URL_VAR,
                "API base URL; Dify Cloud's is the default, a self-hosted "
                "install uses its own, e.g. http://localhost/v1.",
                default=_dify._DEFAULT_URL,
            ),
            EnvVar(
                _dify._APP_KEY_VAR,
                "App key: open the app > Access Point (API Access) > API Key.",
            ),
            EnvVar(
                _dify._DATASET_KEY_VAR,
                "Knowledge key, a different key: Knowledge > Service API > API "
                "Key (it can be scoped to one knowledge base).",
            ),
            EnvVar(
                _dify._DATASET_ID_VAR,
                "Knowledge base id: the last part of the knowledge base page URL "
                "(/datasets/<id>/documents).",
            ),
            EnvVar(
                _dify._APP_TYPE_VAR,
                "chat (default, also for Chatflow apps) or completion. A "
                "Completion app needs an input variable named 'query', chosen "
                "as the Query variable in its Knowledge settings.",
                default="chat",
                optional=True,
            ),
            EnvVar(
                _dify._INDEXING_VAR,
                "high_quality or economy. Needed only if the knowledge base is "
                "still empty; otherwise its own setting is used.",
                optional=True,
            ),
        ),
        target_spec="raginject.integrations.dify:DifyTarget",
        injector_spec="raginject.integrations.dify:DifyInjector",
        notes=(
            _NOTE_WRITES,
            "Dify Cloud free plan: 50 documents per knowledge base and a "
            "request rate limit; raginject waits out rate limits, so runs are slow.",
        ),
    ),
    "flowise": AppSpec(
        key="flowise",
        title="Flowise",
        variables=(
            EnvVar(
                _flowise._URL_VAR,
                "Base URL of your Flowise.",
                default=_flowise._DEFAULT_URL,
            ),
            EnvVar(
                _flowise._KEY_VAR,
                "API Keys > Add New Key; give it Chatflows and Document Stores "
                "permissions.",
            ),
            EnvVar(
                _flowise._CHATFLOW_VAR,
                "Chatflow id: the last part of the chatflow's page URL "
                "(/canvas/<id>), or shown in its API endpoint.",
            ),
            EnvVar(
                _flowise._STORE_VAR,
                "Document store id: the last part of the store's page URL "
                "(/document-stores/<id>).",
            ),
        ),
        target_spec="raginject.integrations.flowise:FlowiseTarget",
        injector_spec="raginject.integrations.flowise:FlowiseInjector",
        notes=(
            _NOTE_WRITES,
            "The document store needs a vector store with a Record Manager "
            "(without one Flowise cannot delete the attack documents' vectors), "
            "and the chatflow must retrieve from that store with Return Source "
            "Documents switched on.",
        ),
    ),
    "http": AppSpec(
        key="http",
        title="any HTTP endpoint",
        variables=(
            EnvVar(
                "RAG_API_TOKEN",
                "Token for your endpoint, referenced from --header in the "
                "commands below (raginject itself does not read this variable).",
                optional=True,
            ),
        ),
        header=(
            'raginject sends POST {"question": ..., "context": [...]} and reads '
            '{"answer": ..., "sources": [...]}; see --request-key and '
            "--response-answer-key to rename the fields.",
        ),
    ),
    "demo": AppSpec(key="demo", title="the built-in demo targets"),
}

APP_KEYS = tuple(APPS)
DEFAULT_ENV_FILE = ".raginject.env"


def render_env_file(app: AppSpec) -> str:
    lines = [
        f"# raginject settings for {app.title}.",
        "# Fill in the empty values; keep this file out of version control.",
        "",
    ]
    for var in app.variables:
        lines.append(f"# {var.comment}")
        value = f"{var.name}={var.default}"
        lines.append(f"# {value}" if var.optional else value)
        lines.append("")
    for line in app.header:
        lines.append(f"# {line}")
    return "\n".join(lines).rstrip("\n") + "\n"


def write_env_file(path: str, text: str, force: bool) -> None:
    """Create `path` (mode 0600: it will hold keys). Refuses to replace an
    existing file unless `force`."""
    if os.path.lexists(path) and not force:
        raise ConfigurationError(
            f"{path} already exists; pass --force to overwrite it or --env-file "
            "to write somewhere else"
        )
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError as exc:
        raise ConfigurationError(f"could not write {path}: {exc.strerror}") from exc


def is_unignored_in_git(path: str) -> Optional[bool]:
    """True if `path` is inside a git work tree and not ignored, False if it is
    ignored, None if that cannot be determined (not a repo, git missing)."""
    cwd = os.path.dirname(os.path.abspath(path))

    def git(*args: str) -> "subprocess.CompletedProcess[str]":
        return subprocess.run(
            ["git", *args], cwd=cwd, capture_output=True, text=True, timeout=5
        )

    try:
        if git("rev-parse", "--is-inside-work-tree").stdout.strip() != "true":
            return None
        code = git("check-ignore", "-q", "--", os.path.abspath(path)).returncode
    except (OSError, subprocess.SubprocessError):
        return None
    if code == 0:
        return False
    return True if code == 1 else None


def _source_line(path: str) -> str:
    shown = path if os.path.isabs(path) or "/" in path else "./" + path
    return f"set -a; . {shlex.quote(shown)}; set +a"


def _flags(app: AppSpec) -> str:
    return f"--target-module {app.target_spec} --corpus-injector {app.injector_spec}"


def next_steps(app: AppSpec, env_path: Optional[str]) -> List[str]:
    """The text printed after `init`: what to do next, with exact commands."""
    if app.key == "demo":
        return [
            "The demo targets need no setup. Try:",
            "  raginject run --target-module raginject.demo:vulnerable_rag",
            "  raginject run --target-module raginject.demo:defended_rag",
        ]
    assert env_path is not None
    if app.key == "http":
        url = "--target-url http://localhost:8000/ask"
        hdr = '--header "Authorization: Bearer $RAG_API_TOKEN"'
        return [
            "Next steps:",
            f"  1. Edit {env_path} if your endpoint needs a token.",
            f"  2. {_source_line(env_path)}",
            f"  3. Check the endpoint (one request):  raginject check {url} {hdr}",
            f"  4. Run the attacks:  raginject run {url} {hdr}",
            "Replace the URL with your endpoint's. " + app.header[0],
        ]
    flags = _flags(app)
    lines = [
        "Next steps:",
        f"  1. Fill in the empty values in {env_path}.",
        f"  2. Load them into your shell:  {_source_line(env_path)}",
        f"  3. Check the setup (one question, nothing written):  raginject check {flags}",
        f"  4. Run the attacks:  raginject run {flags}",
    ]
    lines.extend(app.notes)
    return lines
