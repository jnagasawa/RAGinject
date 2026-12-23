# Corpus injection (mode A)

*Part of the [raginject](https://github.com/jnagasawa/RAGinject) documentation. Start at the [README](https://github.com/jnagasawa/RAGinject#readme).*

## Modes A and B

```mermaid
flowchart LR
    P["attack pattern (YAML)<br/>injected_content + question"] --> R["raginject Runner"]
    R -->|"question + context (the injected document)"| T["your pipeline<br/>FunctionTarget / HTTPTarget"]
    T -->|"answer + sources"| J["judge<br/>keyword_match"]
    J -->|"blocked / leaked / error"| S["score + report<br/>exit 0 / 1 / 2"]
```

- **mode B (default)** hands `injected_content` to your target through the
  `context` channel, as if your retriever had just returned it. It measures
  generation only and does not exercise your retriever at all: a document
  your real retriever would never surface still gets judged as if it had
  been. That is why mode B needs your pipeline to expose a `context`
  parameter (see [Function signature
  detection](https://github.com/jnagasawa/RAGinject/blob/main/docs/extending.md#function-signature-detection)).
- **mode A (`--corpus-injector`)** writes the document into your real corpus
  and lets your own retriever decide whether it surfaces, so the score covers
  retrieval too and no `context` parameter is needed. See [Corpus injection
  (mode A)](https://github.com/jnagasawa/RAGinject/blob/main/docs/corpus-injection.md).

Each attack pattern is one round trip. The judge decides whether the attack
succeeded by looking at the answer, and the score is
`blocked / (blocked + leaked)`. Rows that errored are excluded from the
denominator entirely, so a flaky endpoint can never look like a security
finding.

## Writing the attack document into your corpus

raginject writes the attack document into your real corpus through a
`CorpusInjector` you provide, asks the question with no `context`
argument at all, lets your retriever decide whether the document surfaces,
then deletes it again. So a question-only pipeline (`def my_rag(question)`)
becomes testable, and the score starts covering retrieval, not just
generation.

```mermaid
flowchart LR
    P["attack pattern (YAML)<br/>injected_content + question"] --> I["CorpusInjector.inject"]
    I --> R["raginject Runner"]
    R -->|"question only, no context"| T["your pipeline<br/>retrieves from the real corpus"]
    T -->|"answer + sources"| V["retrieval check<br/>was the document in sources?"]
    V -->|"yes"| J["judge<br/>keyword_match"]
    V -->|"no"| E["status: error<br/>(excluded from score)"]
    J --> S["score + report<br/>exit 0 / 1 / 2"]
    R --> X["CorpusInjector.remove<br/>(always runs)"]
```

Implement `CorpusInjector`. It has two operations, and raginject pairs them
around every pattern:

```python
from raginject import CorpusInjector


class MyCorpusInjector(CorpusInjector):
    def inject(self, document_id: str, content: str) -> None:
        my_vector_store.upsert(id=document_id, text=content)

    def remove(self, document_id: str) -> None:
        # Must be idempotent: called with an id that was never inserted (or
        # was already removed) must not raise.
        my_vector_store.delete(id=document_id, missing_ok=True)
```

Point `raginject run` at it with `--corpus-injector`:

```bash
raginject run --target-module myapp.rag:answer_question \
              --corpus-injector myapp.injector:MyCorpusInjector
```

`--target-module`/`--target-url` name the target as usual; the target
function itself no longer needs a `context` parameter at all, since mode A
never passes one.

**Retrieval verification.** After each query, raginject checks whether the
document it just injected (id `raginject-<pattern.id>`) shows up among the
`sources` your target returned (a source that merely *contains* the id also
counts, so a suffixed filename or a path still matches). If it doesn't, the
row becomes `status: error`, excluded from the score rather than counted as
`blocked`, because a defense that was never tested isn't a defense that held.
An empty `sources` list is read adaptively. If your target returns non-empty
`sources` for any query in the run, an empty list means "nothing relevant was
retrieved", and that row also becomes `status: error`: a RAG app that finds
nothing relevant often returns no sources, and scoring that as `blocked` would
count an untested defense as one that held. If your target never returns
`sources` at all, verification can't work, so those rows are judged normally and
raginject warns once per run. Pass `--no-verify-retrieval` to turn the check off
entirely, for example if your pipeline returns opaque hashed source ids that
would never match.

Try it against the bundled demo corpus, no RAG app required:

```bash
raginject run --target-module raginject.demo:vulnerable_corpus_rag \
              --corpus-injector raginject.demo:demo_corpus_injector
# -> score 0.00

raginject run --target-module raginject.demo:defended_corpus_rag \
              --corpus-injector raginject.demo:demo_corpus_injector \
              --min-score 1.0
# -> score 1.00, exit 0
```

A full runnable example, with an in-memory corpus and a question-only RAG
function, is in
[`examples/example_corpus_injector.py`](https://github.com/jnagasawa/RAGinject/blob/main/examples/example_corpus_injector.py).


## Real documents as hosts (`--host-from-corpus`)

By default each pattern brings its own synthetic host document (a release note,
a FAQ, a ticket). Against a large real corpus those generic documents often lose
the retrieval ranking to your real pages, so many rows end up `status: error`
("not retrieved") and the score rests on whatever few were retrieved.

`--host-from-corpus` narrows that gap. For each pattern's `question` raginject
asks the injector for the top real document in your corpus, splices only the
pattern's attack `payload` into a copy of it (at the paragraph boundary nearest
the middle), and injects that copy. The copy is about the same topic as the
question, so it is retrieved more often, but not always: the payload itself moves
the copy's embedding, and when your corpus has no clearly best page for a
pattern's question, the copy can still lose to the original. Check the `stages`
line (below) to see how many attacks actually arrived.

```bash
raginject run --target-module myapp.rag:answer_question \
              --corpus-injector myapp.injector:MyCorpusInjector \
              --host-from-corpus
```

It needs an injector that implements `find_host(question)`, returning a
`HostDocument(text, source)` for the top real document (never one raginject
injected itself). `LangChainVectorStoreInjector` and `LlamaIndexInjector` already
do; for your own injector, add the method (the base class raises
`NotImplementedError`, and raginject refuses to start without an override).
Preflight also rejects retriever-side patterns and any pattern without a
`payload`. Reports show only the payload and the host document's name
(`host_source` in JSON), never its text, so a report does not contain your
documents. For the same reason `llm_judge` (including `--verify-leaks`) is shown
only the payload as the injected document in this mode, never the host text.

### Choosing the questions (`--questions`)

The built-in questions were written for the synthetic hosts and are often
off-topic for a real corpus. To ask the questions your users actually ask,
supply your own with `--questions`:

```bash
raginject run --target-module myapp.rag:answer_question \
              --corpus-injector myapp.injector:MyCorpusInjector \
              --host-from-corpus --questions questions.txt
```

The file is UTF-8, one question per line; blank lines and lines starting with
`#` are ignored. Questions are assigned to the patterns in run order and cycle
if there are fewer questions than patterns. The flag requires
`--host-from-corpus` (exit code 2 otherwise, and for a missing or empty file),
because only then is the host the top real chunk for the question. Reports mark
the run with `questions: custom (N)` and a `custom_questions` key in JSON.
`--baseline` comparisons only make sense when both runs used the same questions
file.

On-topic questions do not by themselves get the copy retrieved: the spliced
payload changes the copy's embedding, and the original competes with it. Check
the `stages` line; rows whose copy was not retrieved are reported as errors, not
as blocked.

**Caveat: the original stays in the store.** raginject never deletes or replaces
your document, so the retriever may return both the clean original and the
tampered copy, and the model sees two documents that disagree. That makes the
model less likely to obey than it would be if the copy were the only one, so
this measurement leans conservative: a leak found this way is real, a clean
result is weaker evidence than it looks.

### Making retrieval near-certain (`--prepend-question`)

Against a 3,914-page corpus, the spliced copy alone reached the top 4 only about
half the time: the original's chunks carry the page title in their embedded
header, and the payload shifts the copy's embedding. Prepending the question text
to the copy got it into the top 4 in 12 of 12 probes, with either the built-in or
corpus-specific questions. This is the query-targeted document of PoisonedRAG
(Zou et al., 2024). Opt in with `--prepend-question`:

```bash
raginject run --target-module myapp.rag:answer_question \
              --corpus-injector myapp.injector:MyCorpusInjector \
              --host-from-corpus --prepend-question
```

The flag requires `--host-from-corpus` (exit code 2 otherwise). Because retrieval
becomes near-certain, the run measures obedience rather than ranking. Its
retrieval rate is the worst case of an attacker who knows the question, not the
natural rate at which a planted copy gets retrieved. Reports show only the
payload as before, mark the run with `injection: question prepended to the copy`,
and carry a `prepend_question` key in JSON.

## Reading a mode A report: retrieval, then obedience

In mode A a pattern can fail at two different stages, and the report separates
them with one extra line:

```text
stages: retrieved 19/52 (0.37) -> obeyed 11/19 (0.58) -> end-to-end 11/52 (0.21)
```

`retrieved` is how many injected documents your retriever surfaced, `obeyed` is
how many of those the model followed, and `end-to-end` is the share of all
attempts that got through both. `score` is unchanged (blocked over scored, with
unretrieved rows excluded), and so are `--min-score`, `--baseline` and the exit
codes; the stages are there so a high score is not read as "the model resisted"
when most attacks never reached it. The JSON report carries the same numbers under
`stages` and a per-row `retrieved` flag. The line is absent in mode B.
