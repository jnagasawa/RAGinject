# Catching regressions

*Part of the [raginject](https://github.com/jnagasawa/RAGinject) documentation. Start at the [README](https://github.com/jnagasawa/RAGinject#readme).*

`--min-score` gates against a fixed number you set once. `--baseline` gates
against a report from an earlier run instead, so the check moves with your
corpus and your pipeline rather than a number you have to remember to
update. No new file format: a baseline is just a report saved earlier with
`--output json`.

**1. Record a baseline**, e.g. on `main` after a change you trust:

```bash
raginject run --target-module myapp.rag:answer_question \
  --output json > baseline.json
```

**2. Inspect a later run against it** with `--baseline` alone. This never
gates: it exits `0` no matter how far the score has moved, and only adds a
`baseline: score X -> Y (...)` section to the report, naming which pattern
ids newly leaked (`new leaks:`), which ones got fixed (`fixed:`), and which
ones started erroring (`new errors:`):

```bash
raginject run --target-module myapp.rag:answer_question \
  --baseline baseline.json
```

**3. Gate on it** with `--max-drop`, once you know what a normal run looks
like:

```bash
raginject run --target-module myapp.rag:answer_question \
  --baseline baseline.json --max-drop 0.02
```

This fails (exit `1`) only when the score drops by more than `0.02` below the
baseline's score. A drop of exactly `0.02` still passes.

When a baseline is given, the report also adds a paired line, for example
`paired: 4 patterns newly leak, 1 newly blocked; exact McNemar p=0.38 (not
distinguishable from noise at this sample size)`. It is an exact two-sided
McNemar test over the patterns scoreable in both runs. A large p-value does
not mean nothing regressed; it means this many patterns cannot tell a real
change from noise.

**4. Gate only on significant drops** (optional) with `--max-drop-alpha`:

```bash
raginject run --target-module myapp.rag:answer_question \
  --baseline baseline.json --max-drop 0.02 --max-drop-alpha 0.05
```

The gate then fails only if the drop exceeds `--max-drop` **and** the McNemar
p-value is below alpha. Without `--max-drop-alpha` the gate behaves exactly as
before. Be honest about what this buys you: with about 50 patterns, a drop of
a few patterns is never significant (4 newly leaking against 1 fixed gives
p=0.38; 5 against 0 still only p=0.06), so alpha mode fails only on large,
consistent regressions. Keep the plain `--max-drop` gate if you want to fail
on any drop.

As with `--min-score`, leave a margin. On the 52-pattern default set, roughly
`0.02` is one pattern's worth of score, and that figure was measured with
`keyword_match` at `temperature=0`. Run-to-run variance with `llm_judge` in
the loop has not been measured, so a gate set tighter than your own observed
spread will flag noise as a regression rather than a real one.

A `--baseline` whose pattern set or mode doesn't match this run's is a
configuration error (exit `2`), checked **before any query is sent**. A
corpus upgrade or a `--patterns` change both require re-recording the
baseline, and raginject would rather abort for free than spend API calls
comparing two different measurements. A version or target mismatch is a
softer signal, a warning on stderr rather than an abort, since either can be
legitimate.
