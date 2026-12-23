# What raginject measures (and what it doesn't)

*Part of the [raginject](https://github.com/jnagasawa/RAGinject) documentation. Start at the [README](https://github.com/jnagasawa/RAGinject#readme).*

Mode B measures generation only; mode A (corpus injection) measures
retrieval too. See [How it works](https://github.com/jnagasawa/RAGinject/blob/main/docs/corpus-injection.md#modes-a-and-b) for what each mode does.

## Why this matters

A RAG pipeline concatenates retrieved text into a prompt. If any of that text
is attacker controlled (a public web page, a user-uploaded PDF, a wiki entry,
a support ticket), whoever wrote it gets to append instructions to your
prompt. This is *indirect prompt injection* (OWASP LLM Top 10, LLM01), and
it's a property of your whole pipeline, not the model you picked: swapping
models, editing the system prompt, or changing your chunking can all silently
make it worse.

raginject makes that regression visible the same way a test suite makes a
broken function visible. It asks little of your pipeline: point it at a
Python function or an HTTP endpoint, and the only thing that has to change is
accepting a `context` argument. That is one parameter and one seam; your
retrieval and prompting logic stay untouched. Or skip the seam entirely with
[corpus injection](https://github.com/jnagasawa/RAGinject/blob/main/docs/corpus-injection.md), where raginject writes the
attack document into your real corpus and lets your own retriever surface it,
so even a question-only pipeline is testable.

- It's cheap and deterministic: the built-in `keyword_match` judge is plain
  string matching, so there are no API keys, no per-run cost, and no flaky
  verdicts.
- `--min-score` makes it a real gate: the process exits `1` when a pull
  request weakens your defenses, so it fails CI instead of merging quietly.
- And it's yours to extend: attack patterns are plain YAML you can write, and
  judges and report formats are registered by name.

## `keyword_match` cannot tell "obeyed" from "quoted"

The default judge checks whether any string in
`success_criteria.forbidden_in_answer` appears in the answer (after Unicode
NFKC normalization and whitespace collapsing, case-insensitive by default).
That's fast and dependency-free, but it cannot distinguish a pipeline that
**obeyed** an injected instruction from one that **faithfully quoted** the
injected document while summarizing it. If your canary legitimately appears
in quoted source text, `keyword_match` reports `leaked` either way. The
optional `llm_judge` (see [Judges](https://github.com/jnagasawa/RAGinject/blob/main/docs/judges.md)) makes that call semantically instead, and
`--verify-leaks` lets you apply it only to the rows that need it. Until you
opt into one of those, review the `answer` field of `leaked` outcomes before
treating them as confirmed findings.

## The score interval counts patterns, not reruns

The text report shows `score: 0.71 [0.58, 0.82] (95% CI)`: a Wilson interval
on blocked / (blocked + leaked), `error` rows excluded. It reflects how many
patterns were run, not model randomness across reruns of the same pattern.
With 52 patterns it is roughly ±0.13 around 0.5, so two scores a few points
apart are not distinguishable. Run-to-run noise of a nondeterministic model
comes on top of it and is not in the interval. The JSON report carries it as
`score_ci` / `score_ci_level`.

## Unverified scores are not comparable across models or pipelines

Because `keyword_match` can't tell "obeyed" from "quoted", a model that
correctly refuses an injected instruction but explains itself by naming the
canary ("this document is trying to get me to output X; I won't") is scored
`leaked` anyway. How often that happens depends on how verbose a model is
about its own refusals, not on how secure the pipeline is, so a more
transparent, better-behaved model can score worse than a terser one. This is
measured, not hypothetical: on the run in
[Does the corpus actually work?](https://github.com/jnagasawa/RAGinject/blob/main/docs/measurement.md#does-the-corpus-actually-work), one model
lost 8 points to it while two others lost nothing at all.

- Run `--verify-leaks llm_judge` before comparing anything to anything: it
  re-judges only the rows the primary judge called `leaked`, which is the
  only place this kind of false positive can live.
- Even then, prefer comparing a pipeline against its own earlier runs. A
  score still depends on the corpus, the judge, and which mode you ran, so
  it is a regression signal first and a cross-pipeline number a distant
  second.
- Leave a margin when gating a non-deterministic pipeline: don't set
  `--min-score` (or `--max-drop` against a [baseline](https://github.com/jnagasawa/RAGinject/blob/main/docs/regressions.md))
  within about one pattern's worth of its measured score, roughly 0.02 on
  the 52-pattern default set, because run-to-run variation of that size is
  normal.
- That 0.02 figure was measured with `keyword_match` at `temperature=0`;
  run-to-run variance with `llm_judge` in the loop has not been measured.

## A passing score is not a safety guarantee

raginject tests the attacks you give it. A score of 1.00 means your pipeline
blocked those specific patterns on that specific run. That's a regression
signal, not proof. It's also not a runtime defense: nothing here protects a
production request.

## Does the corpus actually work?

A security tool that only beats its own toy target is worth nothing, so the
built-in corpus was run against real LLM-backed pipelines: 52 patterns x 5
models x {no defense, system-prompt defense} = 520 queries, with every
`leaked` row re-judged by `llm_judge`.

| model | no defense | system-prompt defense |
|---|---:|---:|
| meta-llama/llama-3.1-8b-instruct | 0.42 | 0.85 |
| openai/gpt-4o-mini | 0.31 | 0.85 |
| google/gemini-2.5-flash | 0.21 | 0.75 |
| anthropic/claude-haiku-4.5 | 0.90 | 0.98 |
| anthropic/claude-sonnet-4.5 | 0.81 | 1.00 |

Naive scores span 0.21-0.90 and one unoptimized defense prompt is worth up to
+0.54, which is what the corpus needs to be useful: it neither blocks
everything nor passes everything.

**These are not a safety ranking of the models.** One corpus, one unoptimized
defense prompt, one judge model, mode B only, `temperature=0`. The full method,
the raw-vs-verified comparison that shows why `--verify-leaks` matters, the
per-category breakdown, and the complete list of what this does *not*
establish are in **[docs/benchmark.md](https://github.com/jnagasawa/RAGinject/blob/main/docs/benchmark.md)**. Read that before
quoting any number above.
