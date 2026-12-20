# Contributing

Thanks for helping clausegate catch the clauses SPDX ids hide.

## Ground rules

- New detection patterns need a fixture test: one text that must
  flag and, when the clause resembles a standard license, one
  verbatim standard text that must stay CLEAR.
- False positives on verbatim MIT, Apache-2.0, BSD, or GPL text are
  release blockers. Add the standard clause to the whitelist tests.
- Product code stays offline: no network calls, no credentials, no
  runtime dependencies.
- clausegate reports what the text says. It never gives legal
  advice, and wording in findings must keep that line.

## Workflow

```bash
npm ci
npm run build
npm test
npm run lint
node scripts/preflight.js
```

Open an issue with the license excerpt (short, with a source link)
before sending a pattern change, so the wording can be discussed.
