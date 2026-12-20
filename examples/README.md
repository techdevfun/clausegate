# Examples

Synthetic fixtures, written for clausegate. Party names are fictional
and no real license text is copied.

- `excluded-party/` - metadata says MIT, the text excludes a named
  party and bans AI training and crawling. Verdict EXCLUDED, exit 1.
- `mismatch/` - metadata says MIT, the text is noncommercial with a
  LicenseRef-style grant. Verdict REVIEW, exit 2.
- `clean/` - verbatim MIT. Verdict CLEAR, exit 0.

```bash
node dist/cli.js scan examples/excluded-party --party Northwind
node dist/cli.js scan examples/mismatch
node dist/cli.js scan examples/clean
```
