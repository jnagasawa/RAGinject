# GitHub Action

*Part of the [raginject](https://github.com/jnagasawa/RAGinject) documentation. Start at the [README](https://github.com/jnagasawa/RAGinject#readme).*

A composite action that installs raginject and runs `raginject run` as a CI gate.

```yaml
- uses: actions/checkout@v4
- uses: jnagasawa/RAGinject@v0.14.0
  with:
    args: --target-module myapp.rag:answer --min-score 0.8
```

The step's result is raginject's exit code exactly: `0` passed, `1` the `--min-score`/`--max-drop` gate failed, `2` configuration or target error (see the CLI docs).

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `args` | (required) | Arguments after `raginject run`. |
| `version` | `0.14.0` | raginject version to install (pinned to the action's release). Also `latest`, or `local` (see below). Validated against a strict pattern. |
| `extras` | empty | Comma-separated pip extras, e.g. `llm-judge`. |
| `python-version` | `3.11` | Passed to `actions/setup-python`. |
| `setup-python` | `true` | Set `false` if you already set up Python. |
| `working-directory` | `.` | Directory raginject runs in. |
| `fail` | `true` | Fail the step when raginject exits non-zero. Set `false` to read `exit-code` instead. |
| `summary` | `true` | Also write a Markdown report to the job summary. |

## Outputs

- `exit-code`: raginject's exit code. Only readable with `fail: false`: GitHub drops a composite action's outputs when the action fails.
- `report-path`: path of the Markdown report, or empty when none was written.

## Notes

- **No quoting in `args`.** The value is split on whitespace and passed to raginject; nothing is evaluated. Arguments must not contain spaces.
- **Summary.** With `summary: true` the action runs with `--output markdown`, prints the report to the log and appends it to the job summary. If `args` already contains `--output`, the summary is skipped and the run is exactly as given.
- **Secrets** (e.g. `OPENAI_API_KEY` for `llm_judge`) go in the step's `env:`, not in `args`.
- **Reading the exit code without failing the job:** set `fail: false` and an `id`, then check `steps.<id>.outputs.exit-code` (0 passed, 1 gate failed, 2 error).
- **`version: local`** installs raginject from the action's own checkout (`uses: ./`). This repository's CI uses it so unreleased code is tested.
