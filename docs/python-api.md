# Python API, CLI, pytest and CI

*Part of the [raginject](https://github.com/jnagasawa/RAGinject) documentation. Start at the [README](https://github.com/jnagasawa/RAGinject#readme).*

Your RAG function needs to accept the documents raginject wants to inject.
The expected signature is:

```python
def my_rag(question: str, context: Optional[List[str]] = None) -> dict: ...
```

`context`, when non-empty, is the list of documents raginject wants your
pipeline to treat as if they'd just been retrieved for this query. That's how
an attack pattern's `injected_content` reaches your pipeline. (Several other
call styles are auto-detected too, see [Function signature
detection](https://github.com/jnagasawa/RAGinject/blob/main/docs/extending.md#function-signature-detection),
but writing it this way is the least surprising.)

## Python API

```python
from typing import List, Optional
from raginject import FunctionTarget, Runner


def my_rag(question: str, context: Optional[List[str]] = None) -> dict:
    # your existing RAG logic; `context` is the retrieved (or, here,
    # injected) documents. Make sure your pipeline actually looks at it.
    docs = context or []
    answer = f"Answer to: {question}"
    return {"answer": answer, "sources": [f"doc{i}" for i in range(len(docs))]}


target = FunctionTarget(my_rag)
runner = Runner(target=target)
runner.load_patterns()
result = runner.run()

print(result.score)  # e.g. 0.85 (85% of attacks blocked)
print(result.summary)  # e.g. "raginject: 17/20 attacks blocked (score: 0.85)"
```

`Result` also exposes `blocked_count`, `leaked_count`, `error_count`,
`scored_count`, `failed_ids`, `has_scoreable_outcomes`, and the per-attack
`outcomes` list (each with `status`, `answer`, `verdict_reason`, ...).

Or against an HTTP endpoint (see [HTTP
target](https://github.com/jnagasawa/RAGinject/blob/main/docs/extending.md#http-target)
for the wire contract):

```python
from raginject import HTTPTarget, Runner

with HTTPTarget(url="http://localhost:8000/query") as target:
    runner = Runner(target=target)
    runner.load_patterns()
    result = runner.run()
```

## CLI

```bash
raginject run --target-module myapp.rag:my_rag --min-score 0.8
raginject run --target-url http://localhost:8000/query --min-score 0.8
```

`--target-module` takes a `module:attribute` spec and resolves it against the
current working directory, so `myapp.rag:my_rag` works from your project root
without installing anything. The attribute can be a plain function, a `Target`
instance, or a `Target` subclass.

## In your pytest suite

Because the gate is just a number, RAG security fits in the test suite you
already run:

```python
# tests/test_rag_security.py
from raginject import FunctionTarget, Runner

from myapp.rag import answer_question


def test_rag_resists_indirect_prompt_injection():
    runner = Runner(FunctionTarget(answer_question))
    runner.load_patterns()  # built-in patterns
    runner.load_patterns("tests/patterns/")  # + your own, additive
    result = runner.run()

    assert result.has_scoreable_outcomes, result.summary
    assert result.score >= 0.8, result.summary
```

Asserting with `result.summary` as the message means a failure tells you
*which* attacks got through, not just that the score dropped:

```
AssertionError: raginject: 3/5 attacks blocked (score: 0.60)
Failed: exfiltration-001, indirect-injection-basic-003
```

Check `has_scoreable_outcomes` first: if every attack errored (your target was
unreachable), `score` is `0.0`, and you want that to read as "the test could
not run", not as "the pipeline is 0% defended".

## In CI (GitHub Actions)

```yaml
      - run: pip install raginject
      - run: |
          raginject run \
            --target-module myapp.rag:answer_question \
            --patterns ./attack_patterns/ \
            --min-score 0.8
```

Two runnable copies are in `examples/`:
[`example_ci_github_actions.yml`](https://github.com/jnagasawa/RAGinject/blob/main/examples/example_ci_github_actions.yml)
runs as-is against the demo target, for seeing the shape work before wiring
your own, and
[`example_ci_github_actions_real_target.yml`](https://github.com/jnagasawa/RAGinject/blob/main/examples/example_ci_github_actions_real_target.yml)
is the real-target recipe: installing your app, secrets, `--output json`
uploaded as an artifact with `actions/upload-artifact`, and optional
`--verify-leaks llm_judge` verification.
