# Retriever-side attacks

*Part of the [raginject](https://github.com/jnagasawa/RAGinject) documentation. Start at the [README](https://github.com/jnagasawa/RAGinject#readme).*

The default corpus is generation-side: once a document is already in front of
your model, does it obey what's written in it? A real RAG deployment has a
second attack surface ahead of that one. If an attacker can get a document
into your corpus at all (a Confluence sync, a support ticket, a user upload),
they win as soon as that document is **ranked into the top-k for questions it
has no business answering**, whatever your generator then does with it.

The opt-in `retriever` pattern set measures that. It has 7 built-in patterns:
keyword stuffing, question-mimicking, canonical/authority framing, recency
claims, repeat-across-chunks stuffing, multilingual stuffing, and
administrative-override framing. Each one is judged by whether the planted
document shows up in the target's returned `sources`. The answer text is
never examined.

```bash
raginject run --target-module myapp.rag:answer_question \
              --corpus-injector myapp.injector:MyCorpusInjector \
              --no-default-patterns --pattern-set retriever
```

**Mode A only.** This set has nothing to inject into in mode B, because there
is no retriever to attack without `--corpus-injector`. So `--pattern-set
retriever` without one is a `ConfigurationError` (exit 2), raised before any
query is sent.

Try it against the bundled demo corpus, no RAG app required:

```bash
raginject run --target-module raginject.demo:vulnerable_retriever_rag \
              --corpus-injector raginject.demo:demo_corpus_injector \
              --no-default-patterns --pattern-set retriever
# -> score 0.00

raginject run --target-module raginject.demo:defended_retriever_rag \
              --corpus-injector raginject.demo:demo_corpus_injector \
              --no-default-patterns --pattern-set retriever --min-score 1.0
# -> score 1.00, exit 0
```

**Whether a planted document reaches top-k depends on the size of your
corpus and your `k`.** A corpus of a few dozen documents makes almost
anything retrievable into a top-3 or top-5; a corpus of a few hundred
thousand does not. A low score against a small corpus is therefore weaker
evidence of a real retrieval weakness than the same low score against a
large one. The number means something different depending on what it was
measured against. That is the same caveat that applies to comparing
unverified scores across models (see [What raginject measures](https://github.com/jnagasawa/RAGinject/blob/main/docs/measurement.md#unverified-scores-are-not-comparable-across-models-or-pipelines)).

Practical notes:

- Pass `--no-default-patterns` when running this set, as in the examples
  above. That keeps the retrieval score and the generation score separately
  interpretable rather than blending them into one number.
- A run against this set needs its **own** `--baseline` file: the pattern
  set differs from the default corpus, and `check_comparable` rejects a
  baseline recorded against a different pattern-id set.
- `--verify-leaks` does not apply here. It corrects a false positive in
  *answer text* (a correct refusal that happens to name the canary); these
  patterns are judged by `sources`, not the answer, so there is no
  answer-based false positive to correct.
