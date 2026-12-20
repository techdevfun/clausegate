import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  detectFingerprint,
  diffFindings,
  exitCodeOf,
  parseDeclared,
  scanLicenseText,
  scanTree,
  verdictOf,
} from "../dist/scan.js";
import { renderJson, renderSarif, renderSummary } from "../dist/render.js";

const rules = (text) => scanLicenseText("LICENSE", text).map((f) => f.rule);

function fixture(files) {
  const dir = mkdtempSync(join(tmpdir(), "clausegate-"));
  for (const [path, content] of Object.entries(files)) {
    const full = join(dir, path);
    mkdirSync(join(full, ".."), { recursive: true });
    writeFileSync(full, content);
  }
  return dir;
}

const MIT = `MIT License

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction.

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
`;

test("verbatim MIT text produces no findings", () => {
  assert.deepEqual(rules(MIT), []);
});

test("MIT fingerprint is detected", () => {
  assert.equal(detectFingerprint(MIT), "MIT");
});

test("Apache patent termination clause is not flagged", () => {
  const text = [
    "Apache License",
    "Version 2.0, January 2004",
    "If You institute patent litigation against any entity, then any patent",
    "licenses granted to You under this License for that Work shall terminate",
    "as of the date such litigation is filed.",
    "This License does not grant permission to use the trade names,",
    "trademarks, service marks, or product names of the Licensor.",
  ].join("\n");
  assert.deepEqual(rules(text), []);
  assert.equal(detectFingerprint(text), "Apache-2.0");
});

test("BSD redistribution text is not flagged", () => {
  const text =
    "Redistribution and use in source and binary forms, with or without\n" +
    "modification, are permitted provided that the following conditions are met.";
  assert.deepEqual(rules(text), []);
  assert.equal(detectFingerprint(text), "BSD");
});

test("GPL header is not flagged and fingerprint matches", () => {
  const text = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007";
  assert.deepEqual(rules(text), []);
  assert.equal(detectFingerprint(text), "GPL");
});

test("excluded party line is EXCLUDED severity with party extracted", () => {
  const found = scanLicenseText(
    "LICENSE",
    "Excluded Party: Northwind Model Labs and its affiliates.",
  );
  assert.equal(found.length, 1);
  assert.equal(found[0].rule, "excluded-party");
  assert.equal(found[0].severity, "excluded");
  assert.match(found[0].party, /Northwind/);
});

test("no rights granted to a named party is flagged", () => {
  assert.ok(
    rules("No rights are granted to Acme Corp under this license.").includes(
      "excluded-party",
    ),
  );
});

test("except a named party is flagged, except as required is not", () => {
  assert.ok(
    rules("Rights are granted to everyone except Globex Inc.").includes(
      "excluded-party",
    ),
  );
  assert.deepEqual(
    rules("Except as required by applicable law, the software is provided."),
    [],
  );
});

test("LicenseRef identifier is flagged as review", () => {
  const found = scanLicenseText(
    "LICENSE",
    "SPDX-License-Identifier: LicenseRef-Foo-1.0",
  );
  assert.equal(found[0].rule, "licenseref");
  assert.equal(found[0].severity, "review");
});

test("AI training ban is flagged", () => {
  assert.ok(
    rules(
      "You may not use this software to train any machine learning model.",
    ).includes("ai-training-ban"),
  );
});

test("fine-tuning and distillation ban is flagged", () => {
  assert.ok(
    rules("Fine-tuning or distillation of AI models is prohibited.").includes(
      "ai-training-ban",
    ),
  );
});

test("text and data mining opt-out is flagged", () => {
  assert.ok(
    rules("The licensor opts out of text and data mining.").includes(
      "ai-training-ban",
    ),
  );
});

test("benign training mention without prohibition is not flagged", () => {
  assert.deepEqual(
    rules("Documentation includes training material for new users."),
    [],
  );
});

test("crawl ban is flagged both word orders", () => {
  assert.ok(
    rules("Automated crawling of the project site is prohibited.").includes(
      "crawl-ban",
    ),
  );
  assert.ok(
    rules("You may not crawl or scrape this repository.").includes("crawl-ban"),
  );
});

test("field-of-use restriction is flagged", () => {
  assert.ok(
    rules("This license is only for use in academic research.").includes(
      "field-of-use",
    ),
  );
});

test("noncommercial restriction is flagged", () => {
  assert.ok(
    rules("Use is limited to noncommercial purposes.").includes(
      "noncommercial",
    ),
  );
});

test("no-competing-use restriction is flagged", () => {
  assert.ok(
    rules("You may not offer a competing service based on this code.").includes(
      "no-competing-use",
    ),
  );
});

test("source-available families are flagged", () => {
  assert.ok(
    rules("Licensed under the Business Source License 1.1.").includes(
      "source-available",
    ),
  );
  assert.ok(
    rules("This code is source-available, not open source.").includes(
      "source-available",
    ),
  );
  assert.ok(
    rules("Subject to the Commons Clause condition.").includes(
      "source-available",
    ),
  );
});

test("finding carries file, line and verbatim excerpt", () => {
  const found = scanLicenseText(
    "LICENSE-MIT",
    "line one\nExcluded Party: Acme\n",
  );
  assert.equal(found[0].file, "LICENSE-MIT");
  assert.equal(found[0].line, 2);
  assert.match(found[0].excerpt, /Excluded Party: Acme/);
});

test("parseDeclared reads package.json license string", () => {
  const decl = parseDeclared("package.json", '{"license": "MIT"}');
  assert.equal(decl.value, "MIT");
  assert.equal(decl.standard, true);
});

test("parseDeclared reads package.json license object", () => {
  const decl = parseDeclared(
    "package.json",
    '{"license": {"type": "Apache-2.0"}}',
  );
  assert.equal(decl.value, "Apache-2.0");
  assert.equal(decl.standard, true);
});

test("parseDeclared reads pyproject.toml license", () => {
  const decl = parseDeclared(
    "pyproject.toml",
    '[project]\nlicense = {text = "MIT"}\n',
  );
  assert.equal(decl.value, "MIT");
});

test("parseDeclared reads Cargo.toml license", () => {
  const decl = parseDeclared(
    "Cargo.toml",
    '[package]\nlicense = "MIT OR Apache-2.0"\n',
  );
  assert.match(decl.value, /MIT/);
  assert.equal(decl.standard, false);
});

test("clean tree scans CLEAR with exit 0", () => {
  const dir = fixture({ LICENSE: MIT, "package.json": '{"license":"MIT"}' });
  const result = scanTree(dir);
  assert.equal(result.verdict, "CLEAR");
  assert.equal(exitCodeOf(result.verdict), 0);
});

test("mismatch: declared MIT plus restriction in text", () => {
  const dir = fixture({
    LICENSE: "Granted for noncommercial purposes only.\n",
    "package.json": '{"license":"MIT"}',
  });
  const result = scanTree(dir);
  assert.equal(result.verdict, "REVIEW");
  assert.ok(result.findings.some((f) => f.rule === "mismatch"));
  assert.ok(result.findings.some((f) => f.rule === "noncommercial"));
});

test("excluded tree scans EXCLUDED with exit 1", () => {
  const dir = fixture({
    LICENSE: "Excluded Party: Acme Corp.\n",
    "package.json": '{"license":"MIT"}',
  });
  const result = scanTree(dir);
  assert.equal(result.verdict, "EXCLUDED");
  assert.equal(exitCodeOf(result.verdict), 1);
});

test("missing license file is REVIEW, never CLEAR", () => {
  const dir = fixture({ "package.json": '{"license":"MIT"}' });
  const result = scanTree(dir);
  assert.equal(result.verdict, "REVIEW");
  assert.ok(result.findings.some((f) => f.rule === "missing-license"));
});

test("empty tree is REVIEW missing-license", () => {
  const dir = fixture({ "README.md": "hello\n" });
  const result = scanTree(dir);
  assert.equal(result.verdict, "REVIEW");
});

test("nested manifest covered by root license is not missing", () => {
  const dir = fixture({
    LICENSE: MIT,
    "packages/a/package.json": '{"license":"MIT"}',
  });
  const result = scanTree(dir);
  assert.equal(result.verdict, "CLEAR");
});

test("node_modules and vendor are skipped by default", () => {
  const dir = fixture({
    LICENSE: MIT,
    "node_modules/dep/LICENSE": "Excluded Party: Acme Corp.\n",
    "vendor/dep/LICENSE": "Excluded Party: Acme Corp.\n",
  });
  assert.equal(scanTree(dir).verdict, "CLEAR");
});

test("custom exclude skips a directory", () => {
  const dir = fixture({
    LICENSE: MIT,
    "examples/bad/LICENSE": "Excluded Party: Acme Corp.\n",
  });
  assert.equal(scanTree(dir).verdict, "EXCLUDED");
  assert.equal(scanTree(dir, { exclude: ["examples"] }).verdict, "CLEAR");
});

test("party check matches the named excluded party", () => {
  const dir = fixture({ LICENSE: "Excluded Party: Northwind Model Labs.\n" });
  assert.equal(scanTree(dir, { party: "Northwind" }).partyExcluded, true);
  assert.equal(scanTree(dir, { party: "Globex" }).partyExcluded, false);
});

test("valid allow entry suppresses with owner and expiry recorded", () => {
  const dir = fixture({
    LICENSE: "Granted for noncommercial purposes only.\n",
    "clausegate.json": JSON.stringify({
      allow: [
        {
          rule: "noncommercial",
          file: "LICENSE",
          owner: "legal-reviewer",
          expiry: "2027-06-01",
          rationale: "internal evaluation only",
        },
      ],
    }),
  });
  const result = scanTree(dir, { today: "2026-12-20" });
  assert.equal(result.verdict, "CLEAR");
  assert.equal(result.allowed.length, 1);
  assert.equal(result.allowed[0].owner, "legal-reviewer");
});

test("expired allow entry returns REVIEW and keeps the finding", () => {
  const dir = fixture({
    LICENSE: "Granted for noncommercial purposes only.\n",
    "clausegate.json": JSON.stringify({
      allow: [
        {
          rule: "noncommercial",
          owner: "legal-reviewer",
          expiry: "2026-01-01",
          rationale: "internal evaluation only",
        },
      ],
    }),
  });
  const result = scanTree(dir, { today: "2026-12-20" });
  assert.equal(result.verdict, "REVIEW");
  assert.ok(result.findings.some((f) => f.rule === "expired-allowlist"));
  assert.ok(result.findings.some((f) => f.rule === "noncommercial"));
});

test("allow entry without owner or rationale suppresses nothing", () => {
  const dir = fixture({
    LICENSE: "Granted for noncommercial purposes only.\n",
    "clausegate.json": JSON.stringify({
      allow: [{ rule: "noncommercial", expiry: "2027-06-01" }],
    }),
  });
  const result = scanTree(dir, { today: "2026-12-20" });
  assert.equal(result.verdict, "REVIEW");
  assert.ok(result.findings.some((f) => f.rule === "invalid-allowlist"));
});

test("verdictOf ranks excluded above review above clear", () => {
  assert.equal(verdictOf([]), "CLEAR");
  assert.equal(verdictOf([{ severity: "review" }]), "REVIEW");
  assert.equal(
    verdictOf([{ severity: "review" }, { severity: "excluded" }]),
    "EXCLUDED",
  );
});

test("diffFindings reports new and resolved", () => {
  const a = { rule: "noncommercial", file: "LICENSE", line: 1, excerpt: "x" };
  const b = { rule: "crawl-ban", file: "LICENSE", line: 2, excerpt: "y" };
  const diff = diffFindings([a], [b]);
  assert.deepEqual(diff.added, [b]);
  assert.deepEqual(diff.resolved, [a]);
});

test("JSON, SARIF and summary renders carry the verdict", () => {
  const dir = fixture({ LICENSE: "Excluded Party: Acme Corp.\n" });
  const result = scanTree(dir);
  assert.equal(JSON.parse(renderJson(result)).verdict, "EXCLUDED");
  const sarif = JSON.parse(renderSarif(result));
  assert.equal(sarif.version, "2.1.0");
  assert.ok(sarif.runs[0].results.length >= 1);
  assert.match(renderSummary(result), /clausegate: EXCLUDED/);
});

test("restriction wrapped across two lines is still flagged", () => {
  const text =
    "The software may not be used to train, fine-tune,\n" +
    "or distill any machine learning model.\n";
  const found = scanLicenseText("LICENSE", text);
  assert.ok(found.some((f) => f.rule === "ai-training-ban" && f.line === 1));
});
