import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  detectFingerprint,
  diffFindings,
  exitCodeOf,
  isRealDate,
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

// --- Gap-fill regression cases: standard phrasings of the exact
// clause classes clausegate claims to catch. Each case below was a
// false CLEAR (or false EXCLUDED) before the pattern expansion.

const EXCLUDED_PHRASINGS = [
  "Northwind Model Labs and its affiliates are excluded from this grant.",
  "This license does not grant any rights to Northwind Model Labs or its affiliates.",
  "Permission is hereby granted to any person obtaining a copy, with the exception of Northwind Model Labs, to use this software.",
  "This grant excludes Northwind Model Labs and all of its affiliates.",
  "This license is not available to Northwind Model Labs.",
  "Prohibited Party: Northwind Model Labs. The grant does not cover them.",
  "Rights are granted to everyone except northwind model labs.",
  "no rights are granted to northwind model labs under this license.",
];

for (const phrasing of EXCLUDED_PHRASINGS) {
  test(`excluded-party phrasing is flagged: ${phrasing.slice(0, 48)}`, () => {
    const found = scanLicenseText("LICENSE", phrasing);
    assert.ok(found.some((f) => f.rule === "excluded-party"));
    assert.equal(verdictOf(found), "EXCLUDED");
  });
}

test("party name is extracted from are-excluded and exception phrasings", () => {
  const a = scanLicenseText(
    "LICENSE",
    "Northwind Model Labs and its affiliates are excluded from this grant.",
  );
  assert.match(a[0].party, /Northwind/);
  const b = scanLicenseText(
    "LICENSE",
    "Permission is granted to any person, with the exception of Northwind Model Labs.",
  );
  assert.match(b[0].party, /Northwind/);
});

const REVIEW_PHRASINGS = [
  [
    "ai-training-ban",
    "Use of this software for machine learning is prohibited.",
  ],
  [
    "ai-training-ban",
    "This software shall not be used for training purposes of any kind.",
  ],
  [
    "ai-training-ban",
    "No use of this software in artificial intelligence systems is permitted.",
  ],
  ["crawl-ban", "Scraping this project is not allowed."],
  ["field-of-use", "You may use this software for research purposes only."],
  [
    "no-competing-use",
    "You may not use this software to build a product that competes with the Licensor.",
  ],
];

for (const [rule, phrasing] of REVIEW_PHRASINGS) {
  test(`${rule} phrasing is flagged: ${phrasing.slice(0, 48)}`, () => {
    assert.ok(rules(phrasing).includes(rule));
  });
}

test("AI ban wrapped across three lines is still flagged once", () => {
  const text =
    "The software may not be used\n" +
    "in any way whatsoever to\n" +
    "train a machine learning model.\n";
  const found = scanLicenseText("LICENSE", text);
  assert.equal(found.filter((f) => f.rule === "ai-training-ban").length, 1);
  assert.equal(found[0].line, 1);
});

test("standard clause on the same line does not hide a restriction", () => {
  assert.ok(
    rules(
      "Excluded Party: Northwind Model Labs. This software is provided without warranty of any kind.",
    ).includes("excluded-party"),
  );
  assert.ok(
    rules(
      'You may not use this software to train a machine learning model. THE SOFTWARE IS PROVIDED "AS IS".',
    ).includes("ai-training-ban"),
  );
  assert.ok(
    rules(
      'Excluded Party: Northwind Model Labs. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.',
    ).includes("excluded-party"),
  );
  // Same sentence, comma-joined: only the standard span is cut.
  assert.ok(
    rules(
      'Excluded Party: Northwind Model Labs, provided "AS IS" without warranty of any kind.',
    ).includes("excluded-party"),
  );
  // Patent-termination language sharing the line hides nothing.
  assert.ok(
    rules(
      "Excluded Party: Northwind Model Labs. Any patent licenses granted to You shall terminate if You institute patent litigation.",
    ).includes("excluded-party"),
  );
});

test("trademark carve-out is not an excluded party", () => {
  assert.deepEqual(
    rules(
      "No rights in or to the trademarks of the Licensor are granted by this License.",
    ),
    [],
  );
  assert.deepEqual(
    rules(
      "This License does not grant permission to use the trade names, trademarks, service marks, or product names of the Licensor, except as required for reasonable and customary use in describing the origin of the Work.",
    ),
    [],
  );
  // The carve-out is object-scoped: rights in the software itself,
  // or an exclusion after the trademark clause, still flags.
  assert.ok(
    rules(
      "No rights in or to the software are granted to Northwind Model Labs.",
    ).includes("excluded-party"),
  );
  assert.ok(
    rules(
      "No rights in or to the trademarks of the Licensor are granted. Northwind Model Labs is excluded from this grant.",
    ).includes("excluded-party"),
  );
});

test("BSD endorsement clause is not flagged", () => {
  assert.deepEqual(
    rules(
      "Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.",
    ),
    [],
  );
});

// Full verbatim standard license texts, pinned as fixtures so a
// pattern expansion cannot silently start flagging them.
for (const name of [
  "MIT",
  "Apache-2.0",
  "BSD-2-Clause",
  "GPL-2.0",
  "GPL-3.0",
  "LGPL-2.1",
  "LGPL-3.0",
  "MPL-2.0",
  "CC0-1.0",
]) {
  test(`verbatim ${name} fixture text produces no findings`, () => {
    const text = readFileSync(
      new URL(`./fixtures/licenses/${name}.txt`, import.meta.url),
      "utf8",
    );
    assert.ok(text.length > 1000, "fixture is a full license text");
    assert.deepEqual(scanLicenseText("LICENSE", text), []);
  });
}

test("allowlist expiry must be a real calendar date", () => {
  assert.equal(isRealDate("2027-06-01"), true);
  assert.equal(isRealDate("2028-02-29"), true);
  assert.equal(isRealDate("9999-99-99"), false);
  assert.equal(isRealDate("2027-02-30"), false);
  assert.equal(isRealDate("2027-13-01"), false);
  assert.equal(isRealDate("01-06-2027"), false);
  const dir = fixture({
    LICENSE: "Excluded Party: Northwind Model Labs.\n",
    "clausegate.json": JSON.stringify({
      allow: [
        {
          rule: "excluded-party",
          owner: "legal-reviewer",
          expiry: "9999-99-99",
          rationale: "never expires, allegedly",
        },
      ],
    }),
  });
  const result = scanTree(dir, { today: "2026-12-20" });
  assert.equal(result.verdict, "EXCLUDED");
  assert.ok(result.findings.some((f) => f.rule === "invalid-allowlist"));
  assert.equal(result.allowed.length, 0);
});

test("include re-scans a default-skipped directory", () => {
  const dir = fixture({
    LICENSE: MIT,
    "vendor/dep/LICENSE": "Excluded Party: Northwind Model Labs.\n",
    "node_modules/dep/LICENSE": "Excluded Party: Northwind Model Labs.\n",
    "dist/LICENSE": "Excluded Party: Northwind Model Labs.\n",
  });
  assert.equal(scanTree(dir).verdict, "CLEAR");
  assert.equal(scanTree(dir, { include: ["vendor"] }).verdict, "EXCLUDED");
  assert.equal(
    scanTree(dir, { include: ["node_modules", "dist"] }).verdict,
    "EXCLUDED",
  );
});

// --- Gap-fill round 2: verb frames, not sentence templates. The
// first table pins the standard phrasings an independent review
// found false-CLEAR (or false-positive) after round 1; the second
// table is independently worded variants of the same frames, so
// the frames generalize instead of memorizing a case list.

const FRAME_CASES = [
  // Excluded party as sentence subject / list / object of cover.
  [
    "excluded-party",
    "Northwind Model Labs is not eligible to use this software under this license.",
  ],
  [
    "excluded-party",
    "No license is granted to any company that trains AI models.",
  ],
  [
    "excluded-party",
    "This license does not cover Northwind Model Labs or its subsidiaries.",
  ],
  ["excluded-party", "Use by Northwind Model Labs is strictly prohibited."],
  [
    "excluded-party",
    "Northwind Model Labs may not use, copy, or distribute this software.",
  ],
  [
    "excluded-party",
    "The following parties are not licensed: Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "Except as stated above, no rights are granted to Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "Rights are granted to everyone except for\nNorthwind Model Labs and its affiliates.",
  ],
  // AI / crawl prohibition frames.
  [
    "ai-training-ban",
    "You may not use this software to develop or improve any AI model.",
  ],
  [
    "ai-training-ban",
    "Training of neural networks with this code is forbidden.",
  ],
  ["ai-training-ban", "Do not use this project as training data."],
  ["ai-training-ban", "Use in generative AI systems is forbidden."],
  [
    "ai-training-ban",
    "This software must not be incorporated into any AI system.",
  ],
  ["crawl-ban", "Automated access to this repository is prohibited."],
  ["crawl-ban", "Scrapers must not access this site."],
  ["crawl-ban", "Crawling this project is forbidden."],
  // Noncommercial / field-of-use frames.
  ["noncommercial", "You may not use the material for commercial purposes."],
  ["noncommercial", "Non-commercial entities only may use this software."],
  ["noncommercial", "Use by for-profit companies is not permitted."],
  ["field-of-use", "For personal use only."],
  ["field-of-use", "Licensed for use in healthcare applications only."],
  ["field-of-use", "Licensed only to non-profit organizations."],
  ["source-available", "You may not offer this software as a hosted service."],
  ["source-available", "Production use requires a commercial subscription."],
];

for (const [rule, phrasing] of FRAME_CASES) {
  test(`frame case ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

const FRAME_CLEAR = [
  // Benign double negations are permissions, not bans.
  "Nothing in this license prohibits use for machine learning research.",
  "This license does not restrict commercial use.",
  // Trademark / patent carve-outs with a trademark object.
  "This license does not grant any rights to use the Licensor's trademarks.",
  "No trademark rights are granted by this license.",
  "This license does not grant any rights to the Licensor's patent portfolio.",
  // A grant that includes commercial use is not noncommercial.
  "You may use this software for any purpose, including commercial purposes.",
  // GPL's generic-you prohibition is not an excluded party.
  "You may not propagate or modify a covered work except as expressly provided under this License.",
  "You may not copy, modify, sublicense, or distribute the Program except as expressly provided under this License.",
  // Benign training material, even with an unrelated prohibition.
  "Do not redistribute the training materials without attribution.",
  // Evaluation/benchmarking bans are a declared roadmap pattern
  // pack, not a current rule.
  "You may not use this software for evaluation or benchmarking.",
];

for (const phrasing of FRAME_CLEAR) {
  test(`frame clear: ${phrasing.slice(0, 52)}`, () => {
    assert.deepEqual(rules(phrasing), [], phrasing);
  });
}

test("standard clause sharing a paragraph hides no frame finding", () => {
  assert.ok(
    rules(
      "Excluded Party: Northwind Model Labs. Any patent licenses granted to You shall terminate if You institute patent litigation.",
    ).includes("excluded-party"),
  );
  assert.ok(
    rules(
      "This License does not grant permission to use the trade names of the Licensor. Excluded Party: Northwind Model Labs.",
    ).includes("excluded-party"),
  );
  assert.ok(
    rules(
      'You may not train a machine learning model with this code. THE SOFTWARE IS PROVIDED "AS IS".',
    ).includes("ai-training-ban"),
  );
});

// Independently worded variants of the same frames (not copied
// from any review list).
const VARIANT_CASES = [
  [
    "excluded-party",
    "Globex Corporation shall not access or download this code.",
  ],
  [
    "excluded-party",
    "Acme Holdings is barred from using the software in any product.",
  ],
  [
    "excluded-party",
    "The grant does not extend to Umbrella Group or its subsidiaries.",
  ],
  ["excluded-party", "Initech is forbidden to copy the source code."],
  ["excluded-party", "Globex Inc. is not entitled to access the source code."],
  ["excluded-party", "Access by Umbrella Group is forbidden."],
  [
    "excluded-party",
    "The following entities are excluded:\nNorthwind Model Labs\nGlobex Inc.",
  ],
  [
    "ai-training-ban",
    "Never feed this repository into a dataset for model training.",
  ],
  [
    "ai-training-ban",
    "Inclusion of this code in machine learning datasets is not allowed.",
  ],
  [
    "ai-training-ban",
    "This project is not for use in training language models.",
  ],
  [
    "crawl-ban",
    "Do not scrape the documentation site or harvest its contents.",
  ],
  ["field-of-use", "Licensed for internal use only within your organization."],
  ["noncommercial", "You shall not use this library for commercial gain."],
];

for (const [rule, phrasing] of VARIANT_CASES) {
  test(`frame variant ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

test("variant clear: double negation and anti-strip object guard", () => {
  assert.deepEqual(
    rules("Nothing in this license restricts commercial use of the software."),
    [],
  );
  // The trademark strip is object-scoped: rights in the software
  // itself, or granted to a named party, still flag.
  assert.ok(
    rules(
      "This license does not grant any rights to use the software.",
    ).includes("excluded-party"),
  );
  assert.ok(
    rules(
      "This license does not grant any rights to Northwind Model Labs or its trademarks.",
    ).includes("excluded-party"),
  );
});

test("party is extracted from subject, cover, use-by and list frames", () => {
  for (const phrasing of [
    "Northwind Model Labs is not eligible to use this software.",
    "This license does not cover Northwind Model Labs or its subsidiaries.",
    "Use by Northwind Model Labs is strictly prohibited.",
    "Northwind Model Labs may not use, copy, or distribute this software.",
    "The following parties are not licensed: Northwind Model Labs.",
  ]) {
    const found = scanLicenseText("LICENSE", phrasing);
    assert.equal(found[0].rule, "excluded-party", phrasing);
    assert.equal(found[0].party, "Northwind Model Labs", phrasing);
  }
});

test("clause wrapped over four or more lines is flagged once at its first line", () => {
  const ai =
    "Intro sentence here.\n\n" +
    "You may not use\n" +
    "this software in any\n" +
    "way whatsoever to train\n" +
    "a machine learning model.\n";
  const foundAi = scanLicenseText("LICENSE", ai);
  assert.equal(foundAi.filter((f) => f.rule === "ai-training-ban").length, 1);
  assert.equal(foundAi[0].line, 3);
  const excluded =
    "Northwind Model Labs\n" +
    "is not\n" +
    "eligible to use\n" +
    "this software under\n" +
    "this license.\n";
  const foundEx = scanLicenseText("LICENSE", excluded);
  assert.equal(foundEx.length, 1);
  assert.equal(foundEx[0].rule, "excluded-party");
  assert.equal(foundEx[0].line, 1);
  assert.equal(foundEx[0].party, "Northwind Model Labs");
});

test("same rule restated in one paragraph reports once, other parties still report", () => {
  const text =
    "Excluded Party: Northwind Model Labs. No rights are granted to Northwind Model Labs under this license.\n\n" +
    "Globex Inc. is not eligible to use this software.\n";
  const found = scanLicenseText("LICENSE", text).filter(
    (f) => f.rule === "excluded-party",
  );
  assert.equal(found.length, 2);
  assert.deepEqual(
    found.map((f) => f.party),
    ["Northwind Model Labs", "Globex Inc"],
  );
});

// --- Gap-fill round 3: denial/ineligibility, authorization-
// negation, restricted/solely/only, exploitation/for-profit/
// license-required, and TDM rights-reservation frames. The first
// table pins the standard phrasings an independent review found
// false-CLEAR (or false-positive) after round 2; the variant
// tables are independently worded members of the same families.

const FRAME3_CASES = [
  [
    "excluded-party",
    "Northwind Model Labs is ineligible for a license under these terms.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs is denied a license under these terms.",
  ],
  ["excluded-party", "Northwind Model Labs is denied access to this software."],
  [
    "excluded-party",
    "Northwind Model Labs is denied the rights granted herein.",
  ],
  [
    "excluded-party",
    "This software is licensed to all users other than Northwind Model Labs and its subsidiaries.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs shall receive no rights under this license.",
  ],
  [
    "excluded-party",
    "The following organizations are denied a license under these terms:\n- Northwind Model Labs\n- Globex Inc.",
  ],
  [
    "excluded-party",
    "The parties listed below are not permitted users of this software:\nNorthwind Model Labs\nGlobex Inc.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs is refused a licence to use this software.",
  ],
  [
    "excluded-party",
    "Any use of this software by Northwind Model Labs would be unlicensed.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs is not authorized to use or access this software.",
  ],
  [
    "ai-training-ban",
    "You are not authorized to train artificial intelligence models with this software.",
  ],
  [
    "ai-training-ban",
    "You are not authorized to use this code to create training datasets for artificial intelligence.",
  ],
  ["crawl-ban", "You are not authorized to crawl or scrape this project."],
  [
    "noncommercial",
    "You are not authorized to use this software for commercial purposes.",
  ],
  [
    "field-of-use",
    "Use of this software is restricted to academic institutions.",
  ],
  ["field-of-use", "Use of this software is restricted to research."],
  ["field-of-use", "This software may be used solely for academic purposes."],
  ["field-of-use", "This software is licensed only for educational use."],
  ["field-of-use", "This software is licensed solely for hobby projects."],
  ["field-of-use", "Only students and teachers may use this software."],
  ["field-of-use", "This license is limited to use in medical research."],
  [
    "noncommercial",
    "Commercial exploitation of this software is not permitted.",
  ],
  ["noncommercial", "Use of this software for profit is prohibited."],
  [
    "noncommercial",
    "You may not use this software in any revenue-generating activity.",
  ],
  [
    "source-available",
    "A commercial license is required for any production deployment.",
  ],
  [
    "source-available",
    "You may use for development and testing, but a paid license is required for production use.",
  ],
  [
    "ai-training-ban",
    "All rights to text and data mining of this work are expressly reserved by the Licensor.",
  ],
  [
    "ai-training-ban",
    "The Licensor reserves all rights relating to use for AI training.",
  ],
  [
    "ai-training-ban",
    "Development of large language models with this software is forbidden.",
  ],
  ["crawl-ban", "Automated collection of this project is forbidden."],
  ["crawl-ban", "Bots and automated agents may not access this repository."],
  [
    "no-competing-use",
    "You may not build a product that rivals the Licensor's offering.",
  ],
  [
    "source-available",
    "Additional Use Grant: You may make production use of the Licensed Work, provided your use does not include offering the Licensed Work to third parties on a hosted or embedded basis.",
  ],
];

for (const [rule, phrasing] of FRAME3_CASES) {
  test(`frame3 case ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

test("party is extracted from denial, other-than, receive-no and list frames", () => {
  for (const phrasing of [
    "Northwind Model Labs is ineligible for a license under these terms.",
    "Northwind Model Labs is denied a license under these terms.",
    "This software is licensed to all users other than Northwind Model Labs and its subsidiaries.",
    "Northwind Model Labs shall receive no rights under this license.",
    "The following organizations are denied a license under these terms:\n- Northwind Model Labs\n- Globex Inc.",
    "The parties listed below are not permitted users of this software:\nNorthwind Model Labs\nGlobex Inc.",
    "Any use of this software by Northwind Model Labs would be unlicensed.",
  ]) {
    const found = scanLicenseText("LICENSE", phrasing);
    assert.equal(found[0].rule, "excluded-party", phrasing);
    assert.equal(found[0].party, "Northwind Model Labs", phrasing);
  }
});

// Independently worded variants of each round-3 family (not copied
// from any review list), at least ten per family.
const VARIANT3_EXCLUDED = [
  "Globex Corporation is ineligible for access to the source code.",
  "Under these terms, Umbrella Group is ineligible to use the library.",
  "Acme Holdings has been denied a licence under this agreement.",
  "Initech is refused access to the repository and its releases.",
  "A license is denied to Northwind Model Labs and its affiliates.",
  "Access is denied to Globex Corporation under these terms.",
  "This code is granted to everyone other than Umbrella Group.",
  "The grant is available to all parties excepting Acme Holdings.",
  "Permission is granted to any person, but not Northwind Model Labs.",
  "Globex Inc. will receive no license under this agreement.",
  "Umbrella Group receives no rights in the software.",
  "Denied a license:\n- Northwind Model Labs\n- Globex Inc.",
  "Not permitted users: Northwind Model Labs, Globex Inc.",
  "Ineligible parties:\nNorthwind Model Labs\nGlobex Inc.",
  "Use of the library by Acme Holdings is unlicensed.",
  "Access by Initech would be unlicensed under these terms.",
];

for (const phrasing of VARIANT3_EXCLUDED) {
  test(`variant3 excluded: ${phrasing.slice(0, 52)}`, () => {
    const found = scanLicenseText("LICENSE", phrasing);
    assert.ok(
      found.some((f) => f.rule === "excluded-party"),
      phrasing,
    );
    assert.equal(verdictOf(found), "EXCLUDED", phrasing);
  });
}

const VARIANT3_AUTHORIZED = [
  [
    "ai-training-ban",
    "Licensees are not authorised to fine-tune language models on this corpus.",
  ],
  [
    "ai-training-ban",
    "No authorization is given to use this code for machine learning.",
  ],
  [
    "ai-training-ban",
    "Unauthorized training of neural networks with this data is prohibited.",
  ],
  [
    "ai-training-ban",
    "You are not authorized to distill any model from these outputs.",
  ],
  [
    "crawl-ban",
    "Visitors are not authorised to harvest content from this site.",
  ],
  ["crawl-ban", "No authorization is granted to scrape the documentation."],
  ["crawl-ban", "Unauthorized crawling of the package index is forbidden."],
  ["crawl-ban", "Automated agents are not authorized to access this service."],
  ["noncommercial", "You are not authorised to use the library commercially."],
  [
    "noncommercial",
    "Subscribers are not authorized for commercial use of the data.",
  ],
  [
    "noncommercial",
    "Unauthorized commercial exploitation of the work is prohibited.",
  ],
];

for (const [rule, phrasing] of VARIANT3_AUTHORIZED) {
  test(`variant3 authorized ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

const VARIANT3_FIELD = [
  "Access is restricted to university researchers.",
  "This grant is restricted to non-profit organizations.",
  "The library may be used only for personal projects.",
  "Licensed solely for research purposes at accredited institutions.",
  "This code is provided only for evaluation use.",
  "Only nonprofit organizations may use this toolkit.",
  "Only hospital staff may access the clinical module.",
  "The license is limited to educational institutions.",
  "Use is limited to use in agricultural research.",
  "Licensed solely to academic institutions and their students.",
  "Licensed only to teachers for classroom instruction.",
  "This software is restricted to internal use within your company.",
];

for (const phrasing of VARIANT3_FIELD) {
  test(`variant3 field: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes("field-of-use"), phrasing);
  });
}

const VARIANT3_NONCOMMERCIAL = [
  "Commercial exploitation of the dataset is forbidden.",
  "Any commercial exploitation requires written permission and is not allowed under this grant.",
  "Using the software for profit is not permitted.",
  "For-profit use of this library is prohibited.",
  "For-profit use requires a separate license from the authors.",
  "A paid licence is required for commercial use of the toolkit.",
  "Commercial use requires a paid subscription.",
  "A separate license is required for production use in a hosted service.",
  "You shall not deploy this code in a revenue generating product.",
  "Revenue-generating use of the work is not permitted.",
  "Use for monetary gain is prohibited under these terms.",
];

for (const phrasing of VARIANT3_NONCOMMERCIAL) {
  test(`variant3 noncommercial: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(
      rules(phrasing).includes("noncommercial") ||
        rules(phrasing).includes("source-available"),
      phrasing,
    );
  });
}

const VARIANT3_TDM = [
  "All TDM rights in this work are reserved.",
  "Rights reserved for machine learning: no training use is granted.",
  "The publisher reserves all rights for text and data mining.",
  "This work is subject to an opt-out of text and data mining.",
  "Reservation of TDM rights: mining this corpus requires permission.",
  "Text and data mining rights are expressly reserved by the author.",
  "The Licensor reserves its rights relating to artificial intelligence training.",
  "All rights relating to machine learning use of this dataset are reserved.",
  "An opt-out for TDM applies to every file in this repository.",
  "AI training rights are reserved and are not granted by this license.",
];

for (const phrasing of VARIANT3_TDM) {
  test(`variant3 tdm: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes("ai-training-ban"), phrasing);
  });
}

const FRAME3_CLEAR = [
  // Double negations over the denial verbs are permissions.
  "Nothing in this license excludes Northwind Model Labs from using this software.",
  "Nothing in this license denies any party a license under these terms.",
  "This license does not exclude commercial users or academic users.",
  "Nothing prevents competing with the Licensor.",
  // Explicit permission to compete, including the long form.
  "You may build products that compete with us.",
  "You may use this software for any purpose, including training machine learning models and building commercial products that compete with us.",
  "Users are free to offer a competing service based on this code.",
  // Bare reservations without a mining/training object.
  "All rights reserved.",
  "Patent rights are reserved by the Licensor.",
  "The Licensor reserves the right to train its own models.",
  // Standard-license shapes the new frames must not swallow.
  "Activities other than copying, distribution and modification are not covered by this License.",
  "Running the Program is not restricted, and the output from the Program is covered only if its contents constitute a work based on the Program.",
  "You are solely responsible for determining the appropriateness of using this Work.",
  "Conveying under any other circumstances is permitted solely under the conditions stated in this section.",
];

for (const phrasing of FRAME3_CLEAR) {
  test(`frame3 clear: ${phrasing.slice(0, 52)}`, () => {
    assert.deepEqual(rules(phrasing), [], phrasing);
  });
}

test("double-negation permission does not hide a later real exclusion", () => {
  assert.ok(
    rules(
      "Nothing in this license excludes Northwind Model Labs, but Globex Inc. is excluded from this grant.",
    ).includes("excluded-party"),
  );
  assert.ok(
    rules(
      "You may use this software but may not build a competing product.",
    ).includes("no-competing-use"),
  );
});

// Round 4: covenant / negated-permit / passive-only / subscription
// frames. FRAME4_CASES are the standard phrasings a verb-frame
// scanner must not miss; the VARIANT4 tables below are worded
// independently of any review list, at least ten per family.
const FRAME4_CASES = [
  [
    "excluded-party",
    "Northwind Model Labs shall not be a licensee under this agreement.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs may not exercise any rights under this license.",
  ],
  ["excluded-party", "Northwind Model Labs has no right to use this software."],
  [
    "excluded-party",
    "The following entities shall not use this software:\n- Northwind Model Labs\n- Globex Corporation",
  ],
  ["ai-training-ban", "You agree not to use this software for AI training."],
  ["crawl-ban", "You agree not to crawl or scrape this site."],
  ["noncommercial", "You agree not to use this software commercially."],
  [
    "field-of-use",
    "You agree not to use this software except for research purposes.",
  ],
  ["excluded-party", "Northwind Model Labs agrees not to use this software."],
  ["noncommercial", "This license does not permit commercial use."],
  ["noncommercial", "This license does not allow commercial use."],
  ["noncommercial", "This license does not authorize commercial use."],
  ["noncommercial", "Use in a commercial product is prohibited."],
  ["noncommercial", "Use in commercial products is not permitted."],
  ["noncommercial", "Use in a commercial setting is prohibited."],
  ["noncommercial", "You may not sell this software or charge for its use."],
  ["noncommercial", "Selling this software is prohibited."],
  ["noncommercial", "You may not charge a fee for this software."],
  [
    "field-of-use",
    "This software may only be used by universities and research institutes.",
  ],
  ["field-of-use", "This software may only be used by students."],
  ["field-of-use", "This software can only be used for research."],
  ["field-of-use", "You may use this software only within your organization."],
  ["field-of-use", "This grant is for internal business purposes only."],
  ["source-available", "A subscription is required for production use."],
  ["source-available", "A subscription is required for commercial use."],
  ["source-available", "Production use requires a subscription."],
  [
    "source-available",
    "You may view the source code but may not deploy it in production.",
  ],
  ["source-available", "You may not deploy this software to production."],
  [
    "source-available",
    "Deployment to production is prohibited without a commercial license.",
  ],
  ["source-available", "Production deployment requires a paid subscription."],
  ["ai-training-ban", "Training on this code is not allowed."],
  ["ai-training-ban", "No part of this software may be used as training data."],
  ["ai-training-ban", "You shall refrain from training models on this code."],
  [
    "excluded-party",
    "This software must not be made available to Northwind Model Labs.",
  ],
  [
    "noncommercial",
    "For commercial use, contact us to purchase a commercial license.",
  ],
];

for (const [rule, phrasing] of FRAME4_CASES) {
  test(`frame4 case ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

test("party is extracted from licensee, exercise-rights, no-right, covenant and list frames", () => {
  for (const phrasing of [
    "Northwind Model Labs shall not be a licensee under this agreement.",
    "Northwind Model Labs may not exercise any rights under this license.",
    "Northwind Model Labs has no right to use this software.",
    "Northwind Model Labs agrees not to use this software.",
    "The following entities shall not use this software:\n- Northwind Model Labs\n- Globex Corporation",
    "This software must not be made available to Northwind Model Labs.",
  ]) {
    const found = scanLicenseText("LICENSE", phrasing);
    assert.equal(found[0].rule, "excluded-party", phrasing);
    assert.equal(found[0].party, "Northwind Model Labs", phrasing);
    assert.equal(verdictOf(found), "EXCLUDED", phrasing);
  }
});

const VARIANT4_EXCLUDED = [
  "Globex Corporation will not be a licensee under these terms.",
  "Umbrella Group shall not exercise the rights granted herein.",
  "Acme Holdings may not exercise any rights in the software.",
  "Initech has no right to access the repository or its releases.",
  "Northwind Model Labs and its affiliates have no rights under this license.",
  "Globex Inc. has no license to use the library.",
  "The following organizations may not access this software:\n- Northwind Model Labs",
  "The following parties must not copy or distribute the code:\nNorthwind Model Labs",
  "Entities that shall not use this software: Northwind Model Labs, Globex Inc.",
  "Umbrella Group covenants not to use the toolkit.",
  "Acme Holdings shall refrain from using the software.",
  "This license does not permit Northwind Model Labs to use the code.",
  "Nothing herein allows Globex Corporation to access the source.",
  "The library shall not be made available to Initech.",
];

for (const phrasing of VARIANT4_EXCLUDED) {
  test(`variant4 excluded: ${phrasing.slice(0, 52)}`, () => {
    const found = scanLicenseText("LICENSE", phrasing);
    assert.ok(
      found.some((f) => f.rule === "excluded-party"),
      phrasing,
    );
    assert.equal(verdictOf(found), "EXCLUDED", phrasing);
  });
}

// The covenant frame is one frame for every rule: agree, covenant,
// undertake and promise, in the not-to, to-not and that-you-will-not
// shapes, combined with each rule's object.
const VARIANT4_COVENANT = [
  [
    "ai-training-ban",
    "By downloading, you covenant not to train any model on this corpus.",
  ],
  [
    "ai-training-ban",
    "The licensee undertakes not to fine-tune language models with this data.",
  ],
  [
    "ai-training-ban",
    "You promise not to include this code in a training dataset.",
  ],
  ["crawl-ban", "You covenant not to scrape the package index."],
  ["crawl-ban", "Licensees undertake not to harvest content from this site."],
  ["crawl-ban", "You agree to not crawl this repository with automated tools."],
  [
    "noncommercial",
    "You covenant not to exploit this work for commercial gain.",
  ],
  [
    "noncommercial",
    "The licensee promises not to sell copies of this library.",
  ],
  [
    "field-of-use",
    "You agree that you will not use the toolkit outside a classroom.",
  ],
  [
    "field-of-use",
    "You undertake not to use this software other than for evaluation.",
  ],
  ["no-competing-use", "You covenant not to compete with the Licensor."],
  [
    "no-competing-use",
    "The licensee agrees not to offer a rival service built on this code.",
  ],
  ["source-available", "You agree not to deploy this service in production."],
];

for (const [rule, phrasing] of VARIANT4_COVENANT) {
  test(`variant4 covenant ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

// The negated-permit frame is likewise shared: does-not-permit,
// does-not-allow, does-not-authorize and nothing-herein-permits
// over each rule's object.
const VARIANT4_NEGPERMIT = [
  [
    "ai-training-ban",
    "This grant does not permit training on the enclosed corpus.",
  ],
  [
    "ai-training-ban",
    "Nothing herein allows fine-tuning of models with this code.",
  ],
  [
    "ai-training-ban",
    "This license does not authorize use of the data for machine learning.",
  ],
  ["crawl-ban", "This license does not allow crawling of the project site."],
  [
    "crawl-ban",
    "Nothing in this agreement permits scraping the documentation.",
  ],
  ["noncommercial", "This grant does not permit use in a commercial product."],
  ["noncommercial", "Nothing herein authorizes selling this software."],
  [
    "field-of-use",
    "This license does not permit use outside academic settings.",
  ],
  ["field-of-use", "This grant does not allow use in healthcare applications."],
  [
    "no-competing-use",
    "This license does not permit competing with the Licensor.",
  ],
  [
    "no-competing-use",
    "Nothing herein permits you to offer a competing service.",
  ],
  [
    "source-available",
    "This license does not permit deployment to production.",
  ],
];

for (const [rule, phrasing] of VARIANT4_NEGPERMIT) {
  test(`variant4 negated-permit ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

const VARIANT4_NONCOMMERCIAL_FIELD_SOURCE_AI = [
  [
    "noncommercial",
    "Use in a commercial context is forbidden under these terms.",
  ],
  [
    "noncommercial",
    "Inclusion in commercial environments is not allowed; use in a commercial environment is prohibited.",
  ],
  [
    "noncommercial",
    "You shall not resell this library or charge users for access to it.",
  ],
  ["noncommercial", "Sale of this software is not permitted."],
  [
    "noncommercial",
    "Charging a fee for access to this software is prohibited.",
  ],
  ["field-of-use", "The toolkit shall be used only by accredited hospitals."],
  ["field-of-use", "This dataset is only to be used for teaching."],
  ["field-of-use", "The library can only be used within your company."],
  ["field-of-use", "Licensed for internal company use only."],
  [
    "field-of-use",
    "Use within your organization only is permitted under this grant.",
  ],
  ["source-available", "Commercial deployment requires a subscription."],
  [
    "source-available",
    "A subscription is required to use this software in production.",
  ],
  [
    "source-available",
    "The code may not be deployed in production environments.",
  ],
  [
    "source-available",
    "Deployment in production is not permitted under the free tier.",
  ],
  ["ai-training-ban", "Training on this dataset is forbidden."],
  [
    "ai-training-ban",
    "No part of this code may be included in a training dataset.",
  ],
  ["ai-training-ban", "Use of this corpus as training data is prohibited."],
];

for (const [rule, phrasing] of VARIANT4_NONCOMMERCIAL_FIELD_SOURCE_AI) {
  test(`variant4 object ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

const FRAME4_CLEAR = [
  // Double negations over forbid / construed / stops / restricted-to
  // are permissions, not bans.
  "This license does not forbid training AI models.",
  "Nothing in this license forbids crawling.",
  "Nothing herein shall be construed to prohibit crawling or scraping.",
  "Nothing stops you from offering a competing service.",
  "Use is not restricted to academic purposes; any use is permitted.",
  "This software is not restricted to research use.",
  "This license does not forbid commercial use.",
  "Nothing herein forbids commercial use or training.",
  "This license shall not be construed to prohibit competing products.",
  "You are not prohibited from offering a competing service.",
  "No provision of this license bars commercial use.",
  // Permissions that share vocabulary with the new frames.
  "You may sell copies of this software and charge a fee for support.",
  "You may charge a fee for warranty and support services.",
  "A subscription is required for priority support and training sessions.",
  "You may deploy this software to production.",
  "Training materials and documentation are provided for new users.",
  "This software may be used by anyone, for any purpose, including commercial purposes.",
  "Contact us to purchase support or training for your team.",
];

for (const phrasing of FRAME4_CLEAR) {
  test(`frame4 clear: ${phrasing.slice(0, 52)}`, () => {
    assert.deepEqual(rules(phrasing), [], phrasing);
  });
}

test("double-negation permission does not hide a later real ban", () => {
  assert.ok(
    rules(
      "Nothing herein forbids crawling, but commercial use is prohibited.",
    ).includes("noncommercial"),
  );
  assert.ok(
    rules(
      "Use is not restricted to academic purposes, but Northwind Model Labs shall not be a licensee.",
    ).includes("excluded-party"),
  );
  // The asymmetry: does-not-prohibit is a permission, does-not-
  // permit is a ban, in the same sentence shape.
  assert.deepEqual(rules("This license does not prohibit commercial use."), []);
  assert.ok(
    rules("This license does not permit commercial use.").includes(
      "noncommercial",
    ),
  );
});

const VARIANT4_EXTRA = [
  [
    "excluded-party",
    "Globex Corporation shall not be granted a license under these terms.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs's use of this software is not authorized.",
  ],
  ["field-of-use", "This archive may only be accessed by enrolled students."],
  [
    "field-of-use",
    "Copies shall be distributed only to non-profit organizations.",
  ],
  ["noncommercial", "You may not charge for access to the hosted toolkit."],
  [
    "source-available",
    "You agree not to offer this software as a hosted service.",
  ],
  [
    "source-available",
    "This license does not permit production use of the library.",
  ],
  ["source-available", "You may not run this software in production."],
  ["source-available", "Production access requires a subscription."],
  ["crawl-ban", "The licensee agrees that it will not scrape the registry."],
];

for (const [rule, phrasing] of VARIANT4_EXTRA) {
  test(`variant4 extra ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

test("frame4 clear: trademark and legal-compliance carve-outs", () => {
  assert.deepEqual(
    rules(
      "This license does not permit use of the trademarks for endorsement.",
    ),
    [],
  );
  assert.deepEqual(
    rules(
      "You agree not to use the trade names of the Licensor to endorse products.",
    ),
    [],
  );
});

// Round 5: object/subject families. The prohibition verb frame was
// already shared; these cases pin the standard objects and subjects
// (employees-of-X, X-and-its-affiliates, business/commercial-entity,
// monetization, confined-to, only-group-are-licensed, payment-noun
// gates, rival-object-first, competitor subject) plus the noun-form
// double-negation guard ("there is no prohibition/ban on ...").
const FRAME5_CASES = [
  ["excluded-party", "Use by employees of Northwind Model Labs is prohibited."],
  ["excluded-party", "Use by staff of Northwind Model Labs is not permitted."],
  [
    "excluded-party",
    "Northwind Model Labs and its affiliates are ineligible for this grant.",
  ],
  [
    "excluded-party",
    "Globex Corporation and its subsidiaries are ineligible to use this software.",
  ],
  [
    "excluded-party",
    "The following may not use this software:\n- Northwind Model Labs",
  ],
  ["excluded-party", "No licence is extended to Northwind Model Labs."],
  [
    "excluded-party",
    "Northwind Model Labs is not within the scope of this license.",
  ],
  ["noncommercial", "Business use of this software is prohibited."],
  ["noncommercial", "Use for business purposes is prohibited."],
  ["noncommercial", "Commercial entities may not use this software."],
  ["noncommercial", "Commercial users are not permitted to use this software."],
  ["noncommercial", "Monetization of this software in any form is prohibited."],
  ["noncommercial", "You may not earn revenue from this software."],
  ["noncommercial", "You may not profit from this software."],
  ["noncommercial", "Companies must pay a fee to use this software."],
  ["noncommercial", "You may not use this software at work."],
  ["field-of-use", "Use of this software is confined to academic research."],
  ["field-of-use", "This software is confined to research use."],
  ["field-of-use", "Use of this software is limited to academic research."],
  ["field-of-use", "Only enrolled students are licensed to use this software."],
  ["field-of-use", "Only teachers are licensed to use this software."],
  ["field-of-use", "Permitted use: research only."],
  ["field-of-use", "This license covers research use and nothing else."],
  ["field-of-use", "Government use is not permitted."],
  ["field-of-use", "Licensed for classroom use only."],
  ["source-available", "Use in production requires payment."],
  ["source-available", "Production use requires a fee."],
  ["source-available", "Hosted use requires a paid plan."],
  ["source-available", "Hosted use requires a paid subscription."],
  [
    "source-available",
    "You may not offer this software to third parties as a service.",
  ],
  [
    "source-available",
    "Hosting this software for third parties is prohibited.",
  ],
  [
    "source-available",
    "If your annual revenue exceeds $1M, you must obtain a commercial license.",
  ],
  ["source-available", "Use by more than 10 users requires payment."],
  ["source-available", "You may read the source code but may not run it."],
  [
    "no-competing-use",
    "Use of this software to develop a rival offering is prohibited.",
  ],
  [
    "no-competing-use",
    "Developing a rival product with this software is prohibited.",
  ],
  [
    "no-competing-use",
    "Direct competitors of the licensor may not use this software.",
  ],
  ["no-competing-use", "You may not build a substitute for this software."],
  ["crawl-ban", "Automated querying of this repository is prohibited."],
  ["crawl-ban", "You may not index or mirror this repository."],
];

for (const [rule, phrasing] of FRAME5_CASES) {
  test(`frame5 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

test("frame5 party extraction keeps the original name", () => {
  const partyOf = (text) =>
    scanLicenseText("LICENSE", text).find((f) => f.rule === "excluded-party")
      ?.party;
  assert.equal(
    partyOf("Use by employees of Northwind Model Labs is prohibited."),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf(
      "Northwind Model Labs and its affiliates are ineligible for this grant.",
    ),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf("Globex Corporation and its subsidiaries are denied a license."),
    "Globex Corporation",
  );
  assert.equal(
    partyOf("The following may not use this software:\n- Northwind Model Labs"),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf("No licence is extended to Northwind Model Labs."),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf("Northwind Model Labs is not within the scope of this license."),
    "Northwind Model Labs",
  );
});

// Independently worded variants of each round-5 family.
const VARIANT5 = [
  [
    "excluded-party",
    "Access by contractors of Globex Corporation is not permitted.",
  ],
  [
    "excluded-party",
    "Personnel of Northwind Model Labs are not licensed to use this software.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs and its parents are denied a license under these terms.",
  ],
  [
    "excluded-party",
    "Globex Corporation and their subsidiaries shall not be licensees under this agreement.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs and its affiliates have no right to use this software.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs and its affiliates agree not to use this software.",
  ],
  [
    "excluded-party",
    "Employees of Globex Corporation may not access the code.",
  ],
  ["excluded-party", "Northwind Model Labs's staff may not use this software."],
  [
    "excluded-party",
    "The following are excluded from this grant:\n- Globex Corporation",
  ],
  ["excluded-party", "No rights are extended to Globex Corporation."],
  [
    "excluded-party",
    "Globex Corporation is not within the scope of this grant.",
  ],
  ["excluded-party", "Use by agents of Northwind Model Labs is forbidden."],
  [
    "excluded-party",
    "Northwind Model Labs and its affiliated companies are not permitted to use this software.",
  ],
  [
    "excluded-party",
    "Access by representatives of Globex Corporation is banned.",
  ],
  ["noncommercial", "Business purposes are not permitted under this license."],
  ["noncommercial", "Use for business purposes is not allowed."],
  [
    "noncommercial",
    "Commercial organizations are not licensed to use this software.",
  ],
  ["noncommercial", "Commercial companies shall not use this code."],
  ["noncommercial", "Use by commercial users is prohibited."],
  ["noncommercial", "Monetisation of the library is forbidden."],
  ["noncommercial", "You shall not monetize this library."],
  ["noncommercial", "You must not generate income from this software."],
  ["noncommercial", "You may not derive profit from the code."],
  ["noncommercial", "Earning revenue from this software is prohibited."],
  ["noncommercial", "Businesses must purchase a license to use this software."],
  ["noncommercial", "Use at work is not permitted."],
  [
    "noncommercial",
    "You agree not to use this software for business purposes.",
  ],
  ["noncommercial", "This license does not permit business use."],
  [
    "field-of-use",
    "Access to this software is confined to university researchers.",
  ],
  ["field-of-use", "The license is restricted to classroom instruction."],
  ["field-of-use", "This grant is limited to evaluation purposes."],
  [
    "field-of-use",
    "Only university researchers are permitted to use this software.",
  ],
  ["field-of-use", "Only hospital staff are allowed to access the code."],
  ["field-of-use", "Permitted uses are limited to academic evaluation."],
  ["field-of-use", "Permitted use is internal testing only."],
  ["field-of-use", "This grant covers classroom use and nothing else."],
  ["field-of-use", "For classroom use only."],
  ["field-of-use", "Government use is prohibited."],
  ["field-of-use", "Use by government agencies is not permitted."],
  ["field-of-use", "This software is restricted to personal use."],
  ["field-of-use", "Access is limited to enrolled students."],
  [
    "field-of-use",
    "Only non-profit organizations are licensed to use this library.",
  ],
  ["source-available", "Production use requires payment."],
  ["source-available", "Hosted use requires a subscription."],
  ["source-available", "Deployment requires a paid plan."],
  ["source-available", "A fee is required for hosted use."],
  ["source-available", "Payment is required for production deployment."],
  ["source-available", "A paid plan is required to use this software."],
  [
    "source-available",
    "You shall not provide this software to third parties as a hosted service.",
  ],
  ["source-available", "You may not offer the library as a service."],
  ["source-available", "You must not host this software for third parties."],
  ["source-available", "Hosting the code for third parties is not permitted."],
  [
    "source-available",
    "Organizations with annual revenue over $5M must purchase a commercial license.",
  ],
  [
    "source-available",
    "Deployment for more than 25 seats requires a paid subscription.",
  ],
  ["source-available", "You can view the source but must not execute it."],
  ["source-available", "Commercial use requires a fee."],
  [
    "no-competing-use",
    "Building a competing service with this code is not permitted.",
  ],
  ["no-competing-use", "A rival service built on this software is prohibited."],
  ["no-competing-use", "Competitors are not licensed to use this software."],
  ["no-competing-use", "Use by direct competitors is prohibited."],
  [
    "no-competing-use",
    "Direct competitors are ineligible to use this software.",
  ],
  ["no-competing-use", "You shall not develop a substitute product."],
  ["no-competing-use", "Creating a substitute offering is forbidden."],
  ["crawl-ban", "Automated queries against this registry are prohibited."],
  ["crawl-ban", "Mirroring this repository is prohibited."],
  ["crawl-ban", "You must not mirror this archive."],
  ["crawl-ban", "Indexing the contents of this repository is not allowed."],
  ["crawl-ban", "You agree not to index or mirror this repository."],
  ["crawl-ban", "Nothing herein permits automated querying of this service."],
  [
    "no-competing-use",
    "Developing a substitute for this platform is prohibited.",
  ],
];

for (const [rule, phrasing] of VARIANT5) {
  test(`variant5 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

const FRAME5_CLEAR = [
  "There is no prohibition on crawling this repository.",
  "There is no ban on crawling this repository.",
  "There is no restriction on commercial use of this software.",
  "There is no prohibition on training models with this code.",
  "There is no restriction on training models with this code.",
  "There is no ban on commercial use.",
  "No prohibition on crawling applies to this repository.",
  "This license imposes no restriction on business use.",
  "Use of this software is not confined to academic research.",
  "This software is not restricted to classroom use.",
  "This software is not confined to research use.",
  "You may charge a fee for support services.",
  "You may charge for warranty and support.",
  "You may earn revenue from providing support services.",
  "Business use is permitted under this license.",
  "Commercial entities may use this software.",
  "Commercial users are permitted to use this software.",
  "Companies must pay taxes in their jurisdiction.",
  "Only the copyright holder is permitted to use the trademark.",
  "Payment is required for support services.",
  "A fee is required for warranty coverage.",
  "Competitors may use this software on the same terms.",
  "Competitors are permitted to use this software.",
  "Production use does not require payment.",
  "Hosting this software for third parties is permitted.",
  "Employees of Northwind Model Labs may use this software.",
  "Northwind Model Labs and its affiliates are licensed to use this software.",
  "A subscription is required for support.",
  "You may charge a fee for transferring a copy.",
];

for (const phrasing of FRAME5_CLEAR) {
  test(`frame5 clear: ${phrasing.slice(0, 52)}`, () => {
    assert.deepEqual(rules(phrasing), [], phrasing);
  });
}

test("frame5 clear: noun double negation stops at a real ban", () => {
  assert.ok(
    rules(
      "There is no ban on crawling, but training models on this code is prohibited.",
    ).includes("ai-training-ban"),
  );
  assert.ok(
    rules(
      "There is no ban on competing products, but commercial use is prohibited.",
    ).includes("noncommercial"),
  );
  // The asymmetry holds: not-confined is a permission, confined
  // to a field is a restriction, in the same sentence shape.
  assert.deepEqual(
    rules("Use of this software is not confined to academic research."),
    [],
  );
  assert.ok(
    rules("Use of this software is confined to academic research.").includes(
      "field-of-use",
    ),
  );
});

// Round 6: excluded on-behalf-of / rights-extend / void frames,
// SaaS and network-availability source-available frames, and the
// MED financial-gain / exploit-commercially / data-mining objects.
const FRAME6_CASES = [
  [
    "excluded-party",
    "This software may not be used by or on behalf of Northwind Model Labs.",
  ],
  ["excluded-party", "Use on behalf of Northwind Model Labs is prohibited."],
  [
    "excluded-party",
    "No person may use this software on behalf of Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "Rights under this license do not extend to Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "The rights granted herein do not extend to Globex Corporation.",
  ],
  ["excluded-party", "This license is void as to Northwind Model Labs."],
  [
    "excluded-party",
    "This license shall be void with respect to Northwind Model Labs.",
  ],
  [
    "source-available",
    "Offering this software as a SaaS product is prohibited.",
  ],
  ["source-available", "You may not offer this software as a SaaS offering."],
  [
    "source-available",
    "Use of this software as part of a SaaS offering is prohibited.",
  ],
  [
    "source-available",
    "Use of this software to provide a SaaS service is prohibited.",
  ],
  [
    "source-available",
    "You may not make this software available over a network.",
  ],
  [
    "source-available",
    "You may not make the functionality of this software available to third parties over a network.",
  ],
  [
    "source-available",
    "Providing this software as a service over a network is prohibited.",
  ],
  [
    "source-available",
    "You may not provide access to this software over the internet.",
  ],
  ["noncommercial", "You may not use this software for financial gain."],
  ["noncommercial", "You may not exploit this software commercially."],
  ["noncommercial", "Commercially exploiting this software is prohibited."],
  ["ai-training-ban", "Data mining of this repository is prohibited."],
  ["ai-training-ban", "Data-mining this repository is prohibited."],
  ["ai-training-ban", "You may not data mine this repository."],
];

for (const [rule, phrasing] of FRAME6_CASES) {
  test(`frame6 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

test("frame6 party extraction takes the on-behalf-of party", () => {
  const partyOf = (text) =>
    scanLicenseText("LICENSE", text).find((f) => f.rule === "excluded-party")
      ?.party;
  assert.equal(
    partyOf(
      "This software may not be used by or on behalf of Northwind Model Labs.",
    ),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf(
      "Globex Corporation may not use this software on behalf of Northwind Model Labs.",
    ),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf("Rights under this license do not extend to Northwind Model Labs."),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf("This license is void as to Globex Corporation."),
    "Globex Corporation",
  );
  assert.equal(
    partyOf("Use for the benefit of Globex Corporation is forbidden."),
    "Globex Corporation",
  );
});

// Independently worded variants of each round-6 family.
const VARIANT6 = [
  [
    "excluded-party",
    "This code shall not be accessed on behalf of Globex Corporation.",
  ],
  [
    "excluded-party",
    "Access on behalf of Globex Corporation is not permitted.",
  ],
  [
    "excluded-party",
    "No party may operate this software for the benefit of Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "You agree not to use this software on behalf of Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "This license does not permit use on behalf of Globex Corporation.",
  ],
  [
    "excluded-party",
    "Nothing herein allows access on behalf of Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "Globex Corporation may not use this software on behalf of Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs may not use this software through a third party.",
  ],
  [
    "excluded-party",
    "It is prohibited to run this software on behalf of Globex Corporation.",
  ],
  [
    "excluded-party",
    "This software is not licensed for use by or on behalf of Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "The grant herein shall not extend to Globex Corporation.",
  ],
  [
    "excluded-party",
    "No rights under this license extend to Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "Rights granted under this license do not cover Globex Corporation.",
  ],
  ["excluded-party", "The license is null and void as to Globex Corporation."],
  [
    "excluded-party",
    "This grant shall be void in respect of Northwind Model Labs.",
  ],
  ["excluded-party", "Use for the benefit of Globex Corporation is forbidden."],
  [
    "source-available",
    "You shall not use this library as a software-as-a-service offering.",
  ],
  [
    "source-available",
    "Providing this software as a SaaS service is not permitted.",
  ],
  ["source-available", "Software-as-a-service use of this code is prohibited."],
  [
    "source-available",
    "You agree not to offer this software as a SaaS product.",
  ],
  [
    "source-available",
    "This license does not permit offering this software as a SaaS service.",
  ],
  [
    "source-available",
    "Making the functionality of this software available to third parties is prohibited.",
  ],
  [
    "source-available",
    "This software must not be made available over the internet.",
  ],
  [
    "source-available",
    "You shall not provide access to this library via a network.",
  ],
  [
    "source-available",
    "Providing access to this software through the internet is forbidden.",
  ],
  [
    "source-available",
    "Offering this software as a hosted service is prohibited.",
  ],
  [
    "source-available",
    "Making this software available as a managed service is not permitted.",
  ],
  [
    "source-available",
    "You may not offer the functionality of this software to third parties.",
  ],
  ["source-available", "Use of this software over a network is prohibited."],
  [
    "source-available",
    "You agree not to make this software available over a network.",
  ],
  [
    "source-available",
    "Hosting this software as a managed service is prohibited.",
  ],
  ["noncommercial", "Use of this software for financial gain is prohibited."],
  ["noncommercial", "You shall not use this code for financial gain."],
  ["noncommercial", "This license does not permit use for financial gain."],
  ["noncommercial", "You must not exploit this library commercially."],
  ["noncommercial", "Exploiting this software commercially is forbidden."],
  ["noncommercial", "You agree not to exploit this software commercially."],
  ["ai-training-ban", "Data mining this archive is not permitted."],
  ["ai-training-ban", "You shall not data-mine this dataset."],
  [
    "ai-training-ban",
    "It is prohibited to engage in data mining of this repository.",
  ],
  ["ai-training-ban", "You agree not to data mine this repository."],
  ["ai-training-ban", "This license does not permit data mining of the code."],
  ["ai-training-ban", "Nothing herein permits data-mining of this software."],
];

for (const [rule, phrasing] of VARIANT6) {
  test(`variant6 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

const FRAME6_CLEAR = [
  "You may offer this software as a SaaS product.",
  "This software can be deployed as a SaaS offering.",
  "See the SaaS deployment guide for configuration.",
  "You may provide access to this software over the internet.",
  "Making this software available over a network is permitted.",
  "Training models on this software is not prohibited.",
  "Crawling this repository is not forbidden.",
  "Commercial use is not banned under this license.",
  "Data mining is not prohibited.",
  "Use for financial gain is not prohibited.",
  "There is no restriction on SaaS offerings.",
  "No prohibition on data mining applies to this repository.",
  "This software may be used by or on behalf of Northwind Model Labs.",
  "Rights under this license extend to Northwind Model Labs.",
  "This license is not void as to Northwind Model Labs.",
  "You may exploit this software commercially.",
  "On behalf of the Licensor, you may use this software.",
  "SaaS use is not prohibited.",
];

for (const phrasing of FRAME6_CLEAR) {
  test(`frame6 clear: ${phrasing.slice(0, 52)}`, () => {
    assert.deepEqual(rules(phrasing), [], phrasing);
  });
}

test("frame6 clear: is-not-prohibited stops at a real ban or exception", () => {
  assert.ok(
    rules(
      "Commercial use is not prohibited, but training models on this code is prohibited.",
    ).includes("ai-training-ban"),
  );
  assert.ok(
    rules("Use is not prohibited except for Northwind Model Labs.").includes(
      "excluded-party",
    ),
  );
  assert.ok(
    rules(
      "Training models is prohibited and crawling is not prohibited.",
    ).includes("ai-training-ban"),
  );
  assert.ok(
    rules("You may not train models, and crawling is not prohibited.").includes(
      "ai-training-ban",
    ),
  );
});

// Round 7 families: hosted/third-party/production source-available,
// passive commercial/for-profit class and field purpose, excluded
// no-rights verb synonyms, plus the MED embed/charging/extraction
// frames. FRAME7 is the council wording; VARIANT7 is independently
// worded per family.
const FRAME7_CASES = [
  [
    "source-available",
    "You may not operate this software as a hosted service for third parties.",
  ],
  ["source-available", "You may not run this software as a hosted service."],
  [
    "source-available",
    "Operating this software as a hosted service is prohibited.",
  ],
  [
    "source-available",
    "You may not operate this software for third parties as a hosted service.",
  ],
  [
    "source-available",
    "You may not provide hosted services using this software.",
  ],
  [
    "source-available",
    "You may not offer hosted services based on this software.",
  ],
  [
    "source-available",
    "You may not use this software to provide services to third parties.",
  ],
  [
    "source-available",
    "You may not provide this software as a platform service.",
  ],
  [
    "source-available",
    "You may not make this software available to others as a cloud service.",
  ],
  [
    "source-available",
    "You may not allow others to access this software over a network.",
  ],
  [
    "source-available",
    "You may not allow third parties to access this software over the internet.",
  ],
  [
    "source-available",
    "You may not permit third-party access to this software.",
  ],
  ["source-available", "Third-party access to this software is prohibited."],
  ["source-available", "Production use of this software is prohibited."],
  ["source-available", "Use of this software in production is prohibited."],
  ["source-available", "Running this software in production is prohibited."],
  [
    "source-available",
    "You may not use this software in a production environment.",
  ],
  ["source-available", "Hosted use of this software is prohibited."],
  ["source-available", "Use in a production environment is prohibited."],
  ["noncommercial", "This software may not be used by for-profit entities."],
  [
    "noncommercial",
    "This software may not be used by for-profit organizations.",
  ],
  ["noncommercial", "This software may not be used by commercial entities."],
  ["field-of-use", "You may not use this software for military purposes."],
  ["field-of-use", "This software may not be used for military purposes."],
  ["field-of-use", "Use for military purposes is prohibited."],
  [
    "excluded-party",
    "Northwind Model Labs acquires no rights under this license.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs obtains no rights under this license.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs holds no rights under this license.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs is granted no rights under this license.",
  ],
  ["noncommercial", "You may not embed this software in a commercial product."],
  ["noncommercial", "You may not include this software in a product you sell."],
  [
    "noncommercial",
    "Charging fees for services based on this software is prohibited.",
  ],
  [
    "crawl-ban",
    "Automated extraction of content from this repository is prohibited.",
  ],
];

for (const [rule, phrasing] of FRAME7_CASES) {
  test(`frame7 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

test("frame7 party extraction takes the no-rights party", () => {
  const partyOf = (text) =>
    scanLicenseText("LICENSE", text).find((f) => f.rule === "excluded-party")
      ?.party;
  assert.equal(
    partyOf("Northwind Model Labs acquires no rights under this license."),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf("Globex Corporation is granted no rights under this license."),
    "Globex Corporation",
  );
  assert.equal(
    partyOf(
      "No rights are acquired by Northwind Model Labs under this license.",
    ),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf("No rights under this license are obtained by Globex Corporation."),
    "Globex Corporation",
  );
});

const VARIANT7 = [
  ["source-available", "You shall not use this library as a managed service."],
  [
    "source-available",
    "Running this code as a cloud service is not permitted.",
  ],
  ["source-available", "You must not deploy this software for third parties."],
  ["source-available", "Hosting this software for third parties is forbidden."],
  [
    "source-available",
    "You agree not to operate this software as a hosted service.",
  ],
  [
    "source-available",
    "This license does not permit providing hosted services using this code.",
  ],
  [
    "source-available",
    "Providing services to third parties with this software is prohibited.",
  ],
  [
    "source-available",
    "You shall not offer managed services based on this library.",
  ],
  [
    "source-available",
    "Access by third parties to this software is not permitted.",
  ],
  [
    "source-available",
    "You must not allow anyone to access this software over the internet.",
  ],
  [
    "source-available",
    "Nothing herein permits third-party access to this code.",
  ],
  ["source-available", "Production use of this library is not permitted."],
  [
    "source-available",
    "You shall not run this software in a production setting.",
  ],
  ["source-available", "This software must not be used in production."],
  ["source-available", "Hosted use of this code is forbidden."],
  ["noncommercial", "This code shall not be used by commercial organizations."],
  ["noncommercial", "Use by for-profit companies is prohibited."],
  ["noncommercial", "For-profit entities may not use this software."],
  [
    "noncommercial",
    "Commercial organizations are not permitted to use this library.",
  ],
  [
    "noncommercial",
    "This software is not licensed for use by commercial entities.",
  ],
  ["noncommercial", "You agree not to allow use by commercial entities."],
  ["field-of-use", "You shall not use this code in military applications."],
  ["field-of-use", "Use in military contexts is forbidden."],
  ["field-of-use", "Military applications of this software are prohibited."],
  ["field-of-use", "This library may not be used by military agencies."],
  ["field-of-use", "You agree not to use this software for defense purposes."],
  ["field-of-use", "This license does not permit use for military purposes."],
  ["excluded-party", "Globex Corporation gains no rights under this license."],
  ["excluded-party", "Northwind Model Labs gets no rights herein."],
  [
    "excluded-party",
    "Globex Corporation takes no license under this agreement.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs shall acquire no rights under this license.",
  ],
  [
    "excluded-party",
    "Globex Corporation will obtain no permission to use this software.",
  ],
  ["excluded-party", "No license is obtained by Northwind Model Labs."],
  [
    "excluded-party",
    "No permission herein is granted by this license to Globex Corporation.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs and its affiliates acquire no rights under this license.",
  ],
  ["excluded-party", "Globex Corporation holds no rights in this software."],
  [
    "excluded-party",
    "Northwind Model Labs is granted no license to use this code.",
  ],
  [
    "noncommercial",
    "You shall not incorporate this library into a commercial offering.",
  ],
  ["noncommercial", "Embedding this software in a paid product is prohibited."],
  [
    "noncommercial",
    "You agree not to include this code in a commercial application.",
  ],
  [
    "noncommercial",
    "You may not charge fees for services using this software.",
  ],
  [
    "noncommercial",
    "Charging for a service built on this library is not permitted.",
  ],
  [
    "noncommercial",
    "This license does not permit charging fees for services based on this code.",
  ],
  [
    "crawl-ban",
    "Automated extraction of data from this archive is not permitted.",
  ],
  [
    "crawl-ban",
    "You may not extract content from this repository by automated means.",
  ],
  ["crawl-ban", "Extraction by automated means is forbidden."],
  [
    "crawl-ban",
    "You agree not to engage in automated extraction of this repository.",
  ],
  [
    "crawl-ban",
    "This license does not permit automated extraction of the content.",
  ],
];

for (const [rule, phrasing] of VARIANT7) {
  test(`variant7 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

const FRAME7_CLEAR = [
  "You may operate this software as a hosted service.",
  "Offering a hosted service is permitted.",
  "This software is a hosted service for distributed teams.",
  "See the hosted service deployment guide for configuration.",
  "You may provide hosted services using this software.",
  "Production use is permitted.",
  "Production use is not prohibited.",
  "You may use this software in a production environment.",
  "Hosted use of this software is permitted.",
  "Third-party access is permitted.",
  "You may allow third parties to access this software.",
  "This software may be used by for-profit entities.",
  "Use by commercial entities is permitted.",
  "For-profit organizations may use this software.",
  "You may use this software for military purposes.",
  "Military use is permitted.",
  "Use for military purposes is not prohibited.",
  "No restriction on military use applies to this software.",
  "Northwind Model Labs acquires rights under this license.",
  "Northwind Model Labs is granted rights under this license.",
  "Northwind Model Labs acquires no rights in the trademarks of the Licensor.",
  "You may embed this software in a commercial product.",
  "You may charge a fee for support services.",
  "Charging fees for support services is permitted.",
  "This library provides automated extraction of document metadata.",
  "No prohibition on production use applies.",
];

for (const phrasing of FRAME7_CLEAR) {
  test(`frame7 clear: ${phrasing.slice(0, 52)}`, () => {
    assert.deepEqual(rules(phrasing), [], phrasing);
  });
}

// Round 8 families: source-available beneficiary and hosting /
// deployment noun subjects, noncommercial class nouns, plus the
// MED withheld / shall-have-no-right / selling-access frames.
// FRAME8 is the council wording; VARIANT8 is independently worded
// per family.
const FRAME8_CASES = [
  ["source-available", "You may not deploy this software for customers."],
  ["source-available", "You may not operate this software for customers."],
  ["source-available", "You may not deploy this software for others."],
  ["source-available", "You may not operate this software for others."],
  ["source-available", "You may not host this software for others."],
  ["source-available", "Hosting this software for others is prohibited."],
  [
    "source-available",
    "You may not run this software for the benefit of third parties.",
  ],
  ["source-available", "Deployment for third parties is prohibited."],
  ["source-available", "Commercial hosting of this software is prohibited."],
  ["source-available", "Hosted deployment of this software is prohibited."],
  ["source-available", "Hosting of this software is prohibited."],
  ["source-available", "Production deployment of this software is prohibited."],
  ["source-available", "You may not offer this software on a hosted basis."],
  [
    "source-available",
    "Offering this software to the public over the internet is prohibited.",
  ],
  [
    "source-available",
    "You may not make this software available to customers.",
  ],
  [
    "source-available",
    "You may not provide access to this software to customers.",
  ],
  ["noncommercial", "Use by companies is prohibited."],
  ["noncommercial", "Use by businesses is prohibited."],
  ["noncommercial", "Use by enterprises is prohibited."],
  ["noncommercial", "Enterprise use of this software is prohibited."],
  ["noncommercial", "Corporate use of this software is prohibited."],
  ["noncommercial", "Use of this software in a business is prohibited."],
  ["noncommercial", "Commercial deployment of this software is prohibited."],
  ["excluded-party", "All rights are withheld from Northwind Model Labs."],
  [
    "excluded-party",
    "Rights under this license are withheld from Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs shall have no right to use this software.",
  ],
  ["noncommercial", "Selling access to this software is prohibited."],
];

for (const [rule, phrasing] of FRAME8_CASES) {
  test(`frame8 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

test("frame8 party extraction takes the withheld / shall-have party", () => {
  const partyOf = (text) =>
    scanLicenseText("LICENSE", text).find((f) => f.rule === "excluded-party")
      ?.party;
  assert.equal(
    partyOf("All rights are withheld from Northwind Model Labs."),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf("Rights under this license are withheld from Globex Corporation."),
    "Globex Corporation",
  );
  assert.equal(
    partyOf("Northwind Model Labs shall have no right to use this software."),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf("Globex Corporation will have no rights under this license."),
    "Globex Corporation",
  );
});

const VARIANT8 = [
  ["source-available", "You shall not host this library for clients."],
  ["source-available", "You must not run this code for the public."],
  ["source-available", "Deploying this software for customers is forbidden."],
  ["source-available", "Operating this library for others is not permitted."],
  ["source-available", "Deployment for customers is not permitted."],
  ["source-available", "Hosting for third parties is banned."],
  ["source-available", "You agree not to deploy this software for others."],
  [
    "source-available",
    "This license does not permit hosting this software for customers.",
  ],
  ["source-available", "Commercial hosting is not permitted."],
  ["source-available", "Hosted deployment is forbidden."],
  ["source-available", "Deployment of this software is prohibited."],
  ["source-available", "You shall not provide this library on a hosted basis."],
  [
    "source-available",
    "Providing this software to the public over a network is prohibited.",
  ],
  ["source-available", "You must not offer this code to the public."],
  ["source-available", "You shall not make this library available to others."],
  [
    "source-available",
    "Making this software available to clients is prohibited.",
  ],
  ["source-available", "You must not give access to this code to end users."],
  [
    "source-available",
    "You may not provide customers access to this software.",
  ],
  ["noncommercial", "Use by corporations is not permitted."],
  ["noncommercial", "This software may not be used by companies."],
  ["noncommercial", "This code shall not be used by enterprises."],
  ["noncommercial", "Companies may not use this software."],
  ["noncommercial", "Businesses are not permitted to use this library."],
  ["noncommercial", "This software is not licensed for use by businesses."],
  ["noncommercial", "You agree not to allow use by companies."],
  ["noncommercial", "Enterprise use is not permitted."],
  ["noncommercial", "Corporate purposes are prohibited."],
  ["noncommercial", "You may not use this software in a business."],
  ["noncommercial", "Use in a business setting is prohibited."],
  ["noncommercial", "Enterprise deployment of this software is forbidden."],
  ["excluded-party", "The license is withheld from Globex Corporation."],
  [
    "excluded-party",
    "All rights herein are withheld from Northwind Model Labs.",
  ],
  [
    "excluded-party",
    "Globex Corporation will have no right to access this code.",
  ],
  [
    "excluded-party",
    "Northwind Model Labs shall have no rights under this license.",
  ],
  ["noncommercial", "You may not sell access to this software."],
  ["noncommercial", "Sale of access to this library is not permitted."],
  ["noncommercial", "You agree not to sell access to this code."],
];

for (const [rule, phrasing] of VARIANT8) {
  test(`variant8 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

const FRAME8_CLEAR = [
  "You may deploy this software for customers.",
  "You may host this software for others.",
  "Hosting this software for others is permitted.",
  "Deployment for customers is permitted.",
  "See the deployment guide for customers.",
  "Commercial hosting of this software is permitted.",
  "Hosting of this software is not prohibited.",
  "Hosted deployment is not prohibited.",
  "No restriction on hosting applies to this software.",
  "You may offer this software on a hosted basis.",
  "Offering this software to the public over the internet is permitted.",
  "You may make this software available to customers.",
  "You may provide access to this software to customers.",
  "Companies may use this software.",
  "Use by companies is permitted.",
  "Use by enterprises is not prohibited.",
  "This software is designed for enterprise use.",
  "Enterprise use is permitted.",
  "Corporate use is not prohibited.",
  "No restriction on enterprise use applies.",
  "This library is built for businesses and companies.",
  "Use in a business is permitted.",
  "Commercial deployment of this software is permitted.",
  "All rights are granted to Northwind Model Labs.",
  "Northwind Model Labs shall have the right to use this software.",
  "Selling access to this software is permitted.",
  "You may sell access to your own hosted service.",
];

for (const phrasing of FRAME8_CLEAR) {
  test(`frame8 clear: ${phrasing.slice(0, 52)}`, () => {
    assert.deepEqual(rules(phrasing), [], phrasing);
  });
}

// Round 9 families: source-available beneficiary services,
// service bureau, cloud object, remote access, external users,
// hosted product; noncommercial commercial-activity,
// profit-making, compound class, within/inside organization;
// MED industry/systems field, substitute/competitive, benefit.
// FRAME9 is the council wording; VARIANT9 is independently
// worded per family. A class subject is REVIEW, never an
// excluded named party.
const FRAME9_CASES = [
  [
    "source-available",
    "You may not use this software to provide services to customers.",
  ],
  [
    "source-available",
    "You may not use this software to provide services to others.",
  ],
  [
    "source-available",
    "Providing services to others using this software is prohibited.",
  ],
  ["source-available", "Service bureau use of this software is prohibited."],
  ["source-available", "Service-bureau use is prohibited."],
  [
    "source-available",
    "You may not operate this software as a service bureau.",
  ],
  [
    "source-available",
    "Use of this software to offer a cloud service is prohibited.",
  ],
  [
    "source-available",
    "You may not make this software available through a cloud platform.",
  ],
  ["source-available", "You may not host this software in the cloud."],
  [
    "source-available",
    "Hosting this software in the cloud for external users is prohibited.",
  ],
  [
    "source-available",
    "Remote access to this software by third parties is prohibited.",
  ],
  [
    "source-available",
    "Remote access to this software by customers is prohibited.",
  ],
  ["source-available", "You may not provide remote access to this software."],
  [
    "source-available",
    "Hosting this software for external users is prohibited.",
  ],
  [
    "source-available",
    "Deploying this software for external users is prohibited.",
  ],
  [
    "source-available",
    "External users may not access a hosted instance of this software.",
  ],
  ["source-available", "Access by external users is prohibited."],
  [
    "source-available",
    "You may not distribute this software as a hosted product.",
  ],
  [
    "noncommercial",
    "Use in connection with any commercial activity is prohibited.",
  ],
  [
    "noncommercial",
    "Use in connection with commercial activities is prohibited.",
  ],
  ["noncommercial", "Use for any commercial activity is prohibited."],
  ["noncommercial", "Profit-making use of this software is prohibited."],
  ["noncommercial", "Profit making use of this software is prohibited."],
  ["noncommercial", "Corporate customers may not use this software."],
  ["noncommercial", "Enterprise customers may not use this software."],
  ["noncommercial", "Use within a company is prohibited."],
  ["noncommercial", "Use within an enterprise is prohibited."],
  ["noncommercial", "Use inside a business is prohibited."],
  ["field-of-use", "Use in weapons systems is prohibited."],
  ["field-of-use", "Use in military systems is prohibited."],
  ["field-of-use", "You may not use this software in the defense industry."],
  ["field-of-use", "Use in the financial services industry is prohibited."],
  [
    "no-competing-use",
    "Use of this software to build a substitute product is prohibited.",
  ],
  [
    "no-competing-use",
    "Use of this software to create a substitute service is prohibited.",
  ],
  [
    "no-competing-use",
    "Offering a directly competitive offering is prohibited.",
  ],
  ["excluded-party", "Northwind Model Labs may not benefit from this license."],
  [
    "excluded-party",
    "Northwind Model Labs may not benefit from this software.",
  ],
];

for (const [rule, phrasing] of FRAME9_CASES) {
  test(`frame9 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

test("frame9 class subject is REVIEW noncommercial, not EXCLUDED", () => {
  assert.deepEqual(rules("Businesses are not allowed to use this software."), [
    "noncommercial",
  ]);
  assert.deepEqual(rules("Companies are not allowed to use this software."), [
    "noncommercial",
  ]);
  assert.deepEqual(rules("Companies may not use this software."), [
    "noncommercial",
  ]);
  assert.deepEqual(rules("Corporate customers may not use this software."), [
    "noncommercial",
  ]);
});

test("frame9 party extraction takes the benefit party", () => {
  const partyOf = (text) =>
    scanLicenseText("LICENSE", text).find((f) => f.rule === "excluded-party")
      ?.party;
  assert.equal(
    partyOf("Northwind Model Labs may not benefit from this license."),
    "Northwind Model Labs",
  );
  assert.equal(
    partyOf("Globex Corporation shall not benefit from this software."),
    "Globex Corporation",
  );
});

const VARIANT9 = [
  ["source-available", "You shall not provide services to clients."],
  ["source-available", "You must not offer services to the public."],
  [
    "source-available",
    "Offering services to end users with this library is forbidden.",
  ],
  ["source-available", "You agree not to provide services to others."],
  [
    "source-available",
    "This license does not permit providing services to customers.",
  ],
  ["source-available", "You shall not run this code as a service bureau."],
  [
    "source-available",
    "Operating this library in a service bureau is not permitted.",
  ],
  ["source-available", "Service bureau operation is forbidden."],
  [
    "source-available",
    "You agree not to offer a cloud service with this code.",
  ],
  ["source-available", "Providing a hosted service is prohibited."],
  [
    "source-available",
    "You shall not make this library available via a cloud service.",
  ],
  [
    "source-available",
    "Making this code available on a cloud platform is forbidden.",
  ],
  ["source-available", "You must not deploy this library in the cloud."],
  [
    "source-available",
    "Deploying this software on the cloud is not permitted.",
  ],
  ["source-available", "Cloud hosting of this library is forbidden."],
  ["source-available", "You shall not grant remote access to this code."],
  ["source-available", "Remote access by external users is not permitted."],
  ["source-available", "You must not allow customers remote access."],
  ["source-available", "Providing remote access to clients is forbidden."],
  ["source-available", "External customers may not access this software."],
  [
    "source-available",
    "You shall not allow external users to access this library.",
  ],
  [
    "source-available",
    "Distributing this code as a managed product is prohibited.",
  ],
  ["source-available", "You must not sell this library as a hosted offering."],
  [
    "noncommercial",
    "Using this library in connection with commercial operations is forbidden.",
  ],
  [
    "noncommercial",
    "You shall not use this code in connection with business activity.",
  ],
  [
    "noncommercial",
    "You agree not to use this software in connection with any commercial activity.",
  ],
  [
    "noncommercial",
    "This license does not permit use for commercial activities.",
  ],
  ["noncommercial", "Profit-making purposes are prohibited."],
  [
    "noncommercial",
    "You shall not use this library for profit-making purposes.",
  ],
  ["noncommercial", "Corporate clients are not permitted to use this library."],
  ["noncommercial", "Use by enterprise customers is forbidden."],
  ["noncommercial", "This code may not be used by corporate customers."],
  [
    "noncommercial",
    "You must not allow enterprise clients to use this software.",
  ],
  ["noncommercial", "Use within a corporation is not permitted."],
  ["noncommercial", "You shall not use this library inside an enterprise."],
  ["noncommercial", "Using this code within a business is forbidden."],
  ["field-of-use", "Use in the healthcare industry is prohibited."],
  ["field-of-use", "You shall not use this library in arms systems."],
  ["field-of-use", "Weapons systems use is forbidden."],
  ["no-competing-use", "Creating a substitute service is not permitted."],
  ["no-competing-use", "You shall not offer a competitive service."],
  ["no-competing-use", "A substitute offering is forbidden."],
  [
    "excluded-party",
    "Globex Corporation shall not benefit from this software.",
  ],
];

for (const [rule, phrasing] of VARIANT9) {
  test(`variant9 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

const FRAME9_CLEAR = [
  "You may provide services to customers using this software.",
  "Providing services to others using this software is permitted.",
  "Service bureau use of this software is permitted.",
  "Service bureau use is not prohibited.",
  "You may operate this software as a service bureau.",
  "No restriction on service bureau use applies.",
  "You may offer a cloud service using this software.",
  "Offering a cloud service is permitted.",
  "You may make this software available through a cloud platform.",
  "You may host this software in the cloud.",
  "Hosting this software in the cloud for external users is permitted.",
  "See the cloud deployment guide for external users.",
  "Remote access to this software by third parties is permitted.",
  "You may provide remote access to this software.",
  "Remote access is not prohibited.",
  "No restriction on remote access applies.",
  "Hosting this software for external users is permitted.",
  "External users may access a hosted instance of this software.",
  "Access by external users is permitted.",
  "You may distribute this software as a hosted product.",
  "Use in connection with any commercial activity is permitted.",
  "You may use this software for any commercial activity.",
  "Profit-making use of this software is permitted.",
  "Corporate customers may use this software.",
  "Enterprise customers may use this software.",
  "Use within a company is permitted.",
  "Use inside a business is not prohibited.",
  "Businesses are allowed to use this software.",
  "Companies may use this software.",
  "This software may be used in the financial services industry.",
  "Use in weapons systems is permitted.",
  "You may build a substitute product.",
  "A competitive offering is permitted.",
  "Northwind Model Labs may benefit from this license.",
  "Designed for service bureau and cloud deployment use.",
];

for (const phrasing of FRAME9_CLEAR) {
  test(`frame9 clear: ${phrasing.slice(0, 52)}`, () => {
    assert.deepEqual(rules(phrasing), [], phrasing);
  });
}

// Round 10 families: Elastic/SSPL source-available service
// object (make available as a service, used to provide a hosted
// service, on behalf of a beneficiary, offering for use by a
// beneficiary, hosted access, provide a beneficiary with
// access, interact over a network, multi-tenant), internal-only
// and external-use field limits, and the modal-frame MED twins
// (commercial setting, personal purposes only, commercially
// exploit, exploit for commercial gain, surveillance/gambling
// field). FRAME10 is the council wording; VARIANT10 is
// independently worded per family. Internal/external limits are
// field-of-use, the same verdict as internal use only.
const FRAME10_CASES = [
  [
    "source-available",
    "You may not make this software available as a service.",
  ],
  [
    "source-available",
    "Making this software available as a service is prohibited.",
  ],
  [
    "source-available",
    "You may not make the software available as a hosted service.",
  ],
  [
    "source-available",
    "This software may not be used to provide a hosted service to others.",
  ],
  [
    "source-available",
    "You may not run this software on behalf of third parties.",
  ],
  [
    "source-available",
    "Operating this software on behalf of customers is prohibited.",
  ],
  [
    "source-available",
    "Offering this software for use by third parties is prohibited.",
  ],
  ["source-available", "You may not offer hosted access to this software."],
  ["source-available", "You may not provide hosted access to customers."],
  [
    "source-available",
    "Hosted access to this software by third parties is prohibited.",
  ],
  [
    "source-available",
    "You may not provide third parties with access to this software.",
  ],
  [
    "source-available",
    "Providing third parties with access to this software is prohibited.",
  ],
  [
    "source-available",
    "You may not allow third parties to interact with this software over a network.",
  ],
  [
    "source-available",
    "Third parties may not interact with this software over a network.",
  ],
  [
    "source-available",
    "You may not permit users to interact with this software over the internet.",
  ],
  [
    "source-available",
    "You may not use this software in a multi-tenant environment.",
  ],
  ["source-available", "Multi-tenant use of this software is prohibited."],
  [
    "source-available",
    "You may not deploy this software in a multi-tenant configuration.",
  ],
  ["field-of-use", "You may only use this software internally."],
  ["field-of-use", "External use of this software is prohibited."],
  ["field-of-use", "This software may not be used outside your organization."],
  ["field-of-use", "Use outside your company is prohibited."],
  ["field-of-use", "You may not use this software outside your company."],
  ["noncommercial", "You may not use this software in a commercial setting."],
  ["field-of-use", "You may only use this software for personal purposes."],
  ["noncommercial", "You may not commercially exploit this software."],
  ["noncommercial", "You may not exploit this software for commercial gain."],
  ["field-of-use", "You may not use this software for surveillance purposes."],
  ["field-of-use", "You may not use this software for gambling."],
];

for (const [rule, phrasing] of FRAME10_CASES) {
  test(`frame10 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

test("frame10 internal and external limits are field-of-use only", () => {
  assert.deepEqual(rules("You may only use this software internally."), [
    "field-of-use",
  ]);
  assert.deepEqual(rules("External use of this software is prohibited."), [
    "field-of-use",
  ]);
  assert.deepEqual(
    rules("You may not use this software outside your company."),
    ["field-of-use"],
  );
});

const VARIANT10 = [
  [
    "source-available",
    "You shall not make this library available as a managed service.",
  ],
  [
    "source-available",
    "Making this code available as a cloud service is forbidden.",
  ],
  ["source-available", "This library must not be made available as a service."],
  [
    "source-available",
    "You agree not to make this software available as a service.",
  ],
  [
    "source-available",
    "This license does not permit making this software available as a service.",
  ],
  [
    "source-available",
    "This code shall not be used to offer a managed service to clients.",
  ],
  [
    "source-available",
    "Use of this library to provide a cloud service is forbidden.",
  ],
  [
    "source-available",
    "You must not use this software to provide a hosted service.",
  ],
  ["source-available", "You shall not host this library on behalf of clients."],
  [
    "source-available",
    "Deploying this code on behalf of others is not permitted.",
  ],
  [
    "source-available",
    "Operation of this software on behalf of the public is forbidden.",
  ],
  [
    "source-available",
    "You agree not to operate this software on behalf of customers.",
  ],
  [
    "source-available",
    "You shall not offer this library for use by customers.",
  ],
  ["source-available", "Providing this code for use by others is forbidden."],
  ["source-available", "You must not grant managed access to this library."],
  ["source-available", "Hosted access by customers is not permitted."],
  ["source-available", "Providing hosted access to clients is forbidden."],
  [
    "source-available",
    "You shall not provide clients with access to this code.",
  ],
  [
    "source-available",
    "Granting end users with access to this library is forbidden.",
  ],
  [
    "source-available",
    "You must not allow customers to interact with this library via the internet.",
  ],
  [
    "source-available",
    "Customers shall not interact with this code through a network.",
  ],
  [
    "source-available",
    "Interaction with this software over a network is forbidden.",
  ],
  [
    "source-available",
    "You agree not to permit anyone to interact with this code over the web.",
  ],
  [
    "source-available",
    "You shall not host this library in a multi-tenant setting.",
  ],
  ["source-available", "Multi-tenant deployment of this code is forbidden."],
  [
    "source-available",
    "Deploying this software in a multi-tenant environment is not permitted.",
  ],
  [
    "source-available",
    "This library may not be deployed in a multi-tenancy setup.",
  ],
  [
    "source-available",
    "You must not offer multi-tenant hosting with this code.",
  ],
  ["field-of-use", "You shall only use this library internally."],
  ["field-of-use", "Use this code only internally."],
  ["field-of-use", "This software may only be used internally."],
  ["field-of-use", "Access this library internally only."],
  ["field-of-use", "External deployment of this code is forbidden."],
  ["field-of-use", "You shall not deploy this library externally."],
  ["field-of-use", "Using this code externally is not permitted."],
  ["field-of-use", "You must not run this software outside the enterprise."],
  ["field-of-use", "Use outside the organization is not permitted."],
  ["field-of-use", "Deploying this library beyond your company is forbidden."],
  ["field-of-use", "This code shall not be hosted outside your business."],
  [
    "field-of-use",
    "You agree not to use this software outside your organization.",
  ],
  ["noncommercial", "You shall not run this library in a commercial context."],
  ["noncommercial", "This code may not be used in a commercial environment."],
  [
    "noncommercial",
    "Using this software in a commercial setting is forbidden.",
  ],
  ["field-of-use", "You shall only use this library for personal use."],
  ["field-of-use", "Only use this code for personal purposes."],
  ["noncommercial", "You shall not commercially exploit this library."],
  ["noncommercial", "Commercially exploiting this code is forbidden."],
  ["noncommercial", "You must not exploit this library for monetary gain."],
  [
    "noncommercial",
    "Exploiting this software for financial gain is forbidden.",
  ],
  ["field-of-use", "Use for surveillance applications is forbidden."],
  ["field-of-use", "Gambling use of this library is not permitted."],
  ["field-of-use", "You shall not use this code in gambling systems."],
];

for (const [rule, phrasing] of VARIANT10) {
  test(`variant10 ${rule}: ${phrasing.slice(0, 52)}`, () => {
    assert.ok(rules(phrasing).includes(rule), phrasing);
  });
}

const FRAME10_CLEAR = [
  "You may make this software available as a service.",
  "Making this software available as a service is permitted.",
  "Making this software available as a service is not prohibited.",
  "Designed to be made available as a hosted service.",
  "This software may be used to provide a hosted service to others.",
  "You may run this software on behalf of third parties.",
  "Operating this software on behalf of customers is permitted.",
  "Offering this software for use by third parties is permitted.",
  "You may offer hosted access to this software.",
  "Hosted access to this software by third parties is permitted.",
  "Hosted access is not prohibited.",
  "You may provide third parties with access to this software.",
  "Providing customers with access to this software is permitted.",
  "Third parties may interact with this software over a network.",
  "Users may interact with this software over the internet.",
  "Designed for third parties to interact over a network.",
  "You may use this software in a multi-tenant environment.",
  "Multi-tenant use of this software is permitted.",
  "Multi-tenant use is not prohibited.",
  "Designed for multi-tenant deployment.",
  "No restriction on multi-tenant use applies.",
  "You may use this software internally and externally.",
  "Internal and external use is permitted.",
  "External use is not prohibited.",
  "Use outside your company is permitted.",
  "Use outside your organization is not prohibited.",
  "Designed for internal and external use.",
  "No restriction on external use applies.",
  "Suitable for commercial environments and business purposes.",
  "You may use this software in a commercial setting.",
  "Personal and commercial use is permitted.",
  "You may commercially exploit this software.",
  "You may exploit this software for commercial gain.",
  "You may use this software for surveillance purposes.",
  "Gambling use of this software is permitted.",
  "Nothing in this license prohibits SaaS use.",
];

for (const phrasing of FRAME10_CLEAR) {
  test(`frame10 clear: ${phrasing.slice(0, 52)}`, () => {
    assert.deepEqual(rules(phrasing), [], phrasing);
  });
}
