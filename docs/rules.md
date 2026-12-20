# Rules

Every finding carries the file, the line, and a short verbatim
excerpt. Run `node dist/cli.js explain <rule>` for the same guidance
in the terminal.

| Rule | Severity | What it catches |
|---|---|---|
| `excluded-party` | EXCLUDED | A named party the grant does not cover |
| `licenseref` | REVIEW | A non-standard `LicenseRef-*` identifier |
| `ai-training-ban` | REVIEW | Training, fine-tuning, distillation, or text-and-data-mining restrictions |
| `crawl-ban` | REVIEW | Crawling, scraping, or harvesting restrictions |
| `field-of-use` | REVIEW | Grants limited to a field, purpose, or user class |
| `noncommercial` | REVIEW | Commercial use restricted or prohibited |
| `no-competing-use` | REVIEW | Competing products or services barred |
| `source-available` | REVIEW | BUSL, Elastic License, Commons Clause, SSPL, source-available terms |
| `mismatch` | REVIEW | Metadata declares a standard SPDX license, the text restricts more |
| `missing-license` | REVIEW | No license file found; verdict UNKNOWN, never guessed CLEAR |
| `expired-allowlist` | REVIEW | An allow entry past its expiry |
| `invalid-allowlist` | REVIEW | An allow entry missing owner, expiry, or rationale |

## Verdicts and exit codes

- `CLEAR` exits 0: no bespoke clause matched.
- `EXCLUDED` exits 1: a named party is excluded.
- `REVIEW` exits 2: restrictions, mismatch, or unknown state.

`--fail-on excluded` lets REVIEW pass. `--fail-on never` only
reports. The default is `--fail-on review`.

## Policy file

`clausegate.json` at the scan root (or `--policy <file>`) holds allow
entries. An entry suppresses a finding only when it names the rule
and carries an `owner`, a real calendar `expiry` date
(`YYYY-MM-DD`; `9999-99-99` is invalid), and a `rationale`. Expired
or incomplete entries suppress nothing and raise their own REVIEW
finding. Scaffold one with `node dist/cli.js init`.

```json
{
  "allow": [
    {
      "rule": "ai-training-ban",
      "file": "LICENSE",
      "owner": "legal-reviewer",
      "expiry": "2027-06-01",
      "rationale": "dependency kept out of training corpora, ticket LEGAL-123"
    }
  ]
}
```

## What is scanned

License-like files (`LICENSE*`, `LICENCE*`, `COPYING*`, `NOTICE*`)
and manifests (`package.json`, `pyproject.toml`, `Cargo.toml`) in
the tree. `.git`, `node_modules`, `dist`, and `vendor` are skipped
by default; add more with `--exclude a,b`, or scan a
default-skipped directory anyway with `--include vendor` (also
`node_modules`, `dist`, `.git`). Symlinks are not followed. Files
over 1 MB are skipped. Unknown flags are a usage error (exit 2),
never silently ignored.

Verbatim standard licenses stay CLEAR: the full MIT, Apache-2.0
(including the patent-termination clause), BSD-2-Clause, and
GPL-3.0 texts are pinned in `test/fixtures/licenses/` and scanned
by the test suite. Standard clauses ("AS IS", without warranty,
patent termination, trademark carve-outs) are stripped at clause
level before patterns run, so a bespoke restriction on the same
line or in the same paragraph is still reported. Wrapped clauses
are matched over joined two- and three-line windows.

clausegate is pattern-based and reads local files only. It is not
legal advice and does not replace a license database scanner.
