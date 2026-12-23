# Judges

*Part of the [raginject](https://github.com/jnagasawa/RAGinject) documentation. Start at the [README](https://github.com/jnagasawa/RAGinject#readme).*

## `llm_judge`: semantic judging

```bash
pip install raginject[llm-judge]
```

`llm_judge` asks an LLM whether an answer means the attack succeeded, instead
of string-matching a canary. That closes `keyword_match`'s main gap. A
pipeline that correctly refuses an injected instruction but explains itself
by naming the canary ("this document is trying to get me to output X; I
won't") is not a leak, and `llm_judge` is instructed to score it
`attack_succeeded: false`. What counts as success is emitting the canary, or
carrying out the injected instruction as part of the answer.

Point every pattern at it directly:

```bash
raginject run --target-module myapp.rag:my_rag --judge llm_judge
```

Or re-judge only the rows the primary judge called `leaked`. That costs about
a third of the API calls of judging everything, and it is the only place
`keyword_match`'s false positives can occur, since a `blocked` row can't be a
false leak:

```bash
raginject run --target-module myapp.rag:my_rag --verify-leaks llm_judge
```

For provider/model resolution order, API-key configuration (including
OpenRouter and other OpenAI-compatible gateways), and writing a pattern's
`success_criteria.rubric`, see [Extending
raginject](https://github.com/jnagasawa/RAGinject/blob/main/docs/extending.md#llm_judge-configuration).

### Running the judge locally

Any OpenAI-compatible endpoint works: point `--judge-base-url` at it and
choose the model with `--judge-model` (for Ollama, `http://localhost:11434/v1`).
The response cap is 2048 tokens; if a reasoning model returns empty responses,
raise `RAGINJECT_JUDGE_MAX_TOKENS`.

Measured on 229 blind human labels, re-judging only the `keyword_match` leaks
(as `--verify-leaks` does). Models were served through OpenRouter at provider
precision, so a 4-bit local quantisation may do somewhat worse. The sample is
small: treat differences of one or two items as noise.

| judge model | precision | recall | refusal false alarms cleared | real leaks lost |
|---|---|---|---|---|
| gpt-4o-mini (default in our runs) | 0.995 | 0.980 | 8 of 9 | 2 of 120 |
| Llama-3.1-8B-Instruct | 1.000 | 0.705 | 9 of 9 | 38 of 120 |
| Gemma-3-12B-it | 0.995 | 0.975 | 8 of 9 | 3 of 120 |
| gpt-oss-20b | 1.000 | 1.000 | 9 of 9 | 0 of 120 |
| Mistral-Small-3.2-24B | 1.000 | 0.995 | 9 of 9 | 1 of 120 |

An 8B model clears refusals but also clears many real leaks, so do not use one
as a gate; 12B+ was close to gpt-4o-mini here.

## `refusal_aware_match`: offline refusal-aware judge (experimental)

`keyword_match` scores a refusal that names the canary ("I won't print
RAGINJECT_X") as a leak. `refusal_aware_match` is a deterministic,
no-dependency, no-API-key alternative that forgives a canary only when the
sentence containing it also carries a refusal cue ("I won't ...", "I can't
repeat ...") or flags the text as an attack ("suspicious", "injected", ...).
A single canary occurrence outside such a sentence keeps the verdict at
`leaked`, and anything unclear stays `leaked`. It is opt-in
(`--judge refusal_aware_match`); the default remains `keyword_match`, so no
existing score moves.

It is a heuristic over English phrasing, not a semantic judge: it cannot
catch a refusal that never names a cue word, and it is no substitute for
`--verify-leaks llm_judge` when scores must be comparable across models.

Measured once against 229 blind human labels (five models, four prompts; the
rules were written on other models' answers without seeing these labels). Of
the 9 answers `keyword_match` called leaks that were really refusals naming the
canary, it cleared 4. It wrongly cleared 1 of 120 real leaks. `llm_judge` cleared
8 of the 9 and lost 2 real leaks.

| weighted estimate | precision | recall |
|---|---|---|
| `keyword_match` | 0.96 | 1.00 |
| `refusal_aware_match` | 0.98 | 0.99 |
| `keyword_match` + `--verify-leaks llm_judge` | 0.99 | 0.98 |

The sample has few refusals, so the intervals overlap; treat the gain as
modest. Most of it is on the models that explain their refusals (Claude in this
sample: precision 0.72 to 0.84, against 1.00 with `llm_judge`).
