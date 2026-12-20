export const VERSION = "0.1.0";

export type Severity = "excluded" | "review";

export interface RuleDef {
  id: string;
  severity: Severity;
  title: string;
  why: string;
  fix: string;
  patterns: RegExp[];
}

/**
 * Pattern rules for bespoke license clauses that an SPDX identifier
 * hides. Patterns run per line (plus joined two- and three-line
 * windows for wrapped clauses) over license-like files only.
 * Standard-clause spans (for example the Apache patent-termination
 * clause) are stripped at clause level in scan.ts, so verbatim
 * MIT/Apache/BSD/GPL text stays CLEAR without hiding a bespoke
 * restriction that shares the line.
 */
export const RULES: RuleDef[] = [
  {
    id: "excluded-party",
    severity: "excluded",
    title: "Excluded party named in the license text",
    why: "The license grants rights to everyone except a named party. If that party is you, your employer, or your customer, the grant does not cover you even when metadata says MIT.",
    fix: "Check whether the named party covers you. If it does, do not adopt the dependency without written permission or a different license. If it does not, record an allow entry with owner, expiry and rationale.",
    patterns: [
      /excluded part(y|ies)/i,
      /prohibited part(y|ies)/i,
      /denied part(y|ies)/i,
      /\b(is|are) excluded from (this|the) (grant|license|licence|permission)\b/i,
      /\bexcluded from (this|the) (grant|license|licence)\b/i,
      /\b(grant|license|licence|permission) excludes\b/i,
      /\bexcludes\s+[A-Z][\w&.'-]*/,
      // "No rights are granted to <Party>", but not GPL-3's "gives
      // no permission to license the work in any other way": the
      // word after "to" must not be an infinitive verb.
      /no (rights|license|permission|grant)[^.]{0,70}\bto\s+(?!license\b|use\b|copy\b|modify\b|distribute\b|sublicense\b|sell\b|make\b|the\b)/i,
      /(rights|license|permission) (is|are) not granted to/i,
      /not (licensed|granted|available) to [A-Z]/,
      /does not (apply|extend) to [A-Z]/,
      // "does not grant any rights to <Party>" (rights/license, not
      // "permission to use the trade names" - that is stripped as a
      // trademark carve-out before patterns run).
      /does not grant (any )?(rights|a license|the license|any license)\b[^.]{0,40}\bto\s+\w/i,
      /do(es)? not confer (any )?(rights|a license)\b[^.]{0,40}\bto\s+\w/i,
      /no grant is made to\s+\w/i,
      /with the exception of\s+[A-Z][\w&.'-]*/,
      /with the exception of\s+(?!the\b|a\b|an\b|those\b|these\b|that\b)[a-z][\w&.'-]*(?: [a-z][\w&.'-]*){1,3}/,
      /\bexcept (for )?(?!as\b|to\b|that\b|where\b|when\b|in\b|under\b|by\b|with\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3}/,
      // Lowercase party after a grant-to-everyone shape:
      // "Rights are granted to everyone except northwind model labs."
      /\b(granted|licensed|available) to\b[^.]{0,60}\bexcept (for )?(?!as\b|to\b|that\b|where\b|when\b|in\b|under\b|by\b|with\b)\w/i,
      /\b(everyone|everybody|any person|any party|all persons|all users|all parties|the public)\b[^.]{0,40}\bexcept (for )?(?!as\b|to\b|that\b|where\b|when\b|in\b|under\b|by\b|with\b)\w/i,
    ],
  },
  {
    id: "licenseref",
    severity: "review",
    title: "Non-standard LicenseRef identifier",
    why: "A LicenseRef identifier means the license is not a standard SPDX license. Tooling that only reads the identifier cannot tell you what the text actually restricts.",
    fix: "Read the full license text the LicenseRef points to and review every bespoke clause before adopting.",
    patterns: [/LicenseRef-[A-Za-z0-9.-]+/],
  },
  {
    id: "ai-training-ban",
    severity: "review",
    title:
      "AI training, fine-tuning, distillation or text-and-data-mining restriction",
    why: "The text restricts training, fine-tuning, distillation, or text and data mining. That can block model training, evaluation, and some search or indexing pipelines.",
    fix: "Confirm with the owner of your AI pipeline whether this restriction covers your use. Keep the dependency out of training and evaluation corpora until cleared.",
    patterns: [
      /(train|training|fine-?tun\w*|distill\w*)[^.]{0,70}(model|machine learning|\bAI\b|neural|dataset)/i,
      /(model|machine learning|\bAI\b|neural)[^.]{0,70}(train|training|fine-?tun\w*|distill\w*)/i,
      /text and data mining/i,
      /(opts?[ -]?out)[^.]{0,50}(mining|training|crawl)/i,
      // "Use of this software for machine learning is prohibited."
      // "No use of this software in artificial intelligence systems
      // is permitted." Prohibition context is also gated in scan.ts.
      /(machine learning|artificial intelligence|\bAI\b)[^.]{0,60}(prohibit\w*|forbid\w*|not permitted|not allowed|banned)/i,
      /(prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not)[^.]{0,60}(machine learning|artificial intelligence)/i,
      /\bno use\b[^.]{0,80}(artificial intelligence|machine learning|\bAI\b)/i,
      // "shall not be used for training purposes of any kind"
      /\b(training|train)\b[^.]{0,30}\bpurposes?\b/i,
      /(shall not|may not|must not|not) be used[^.]{0,50}\btraining\b/i,
    ],
  },
  {
    id: "crawl-ban",
    severity: "review",
    title: "Crawling or scraping restriction",
    why: "The text restricts crawling, scraping, or harvesting. That can block mirrors, indexers, security scanners, and dataset builders.",
    fix: "Check whether your mirroring, indexing, or scanning use is covered. Do not crawl the source until cleared.",
    patterns: [
      /(crawl\w*|scrap\w*|spider\w*|harvest\w*)[^.]{0,60}(prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not|banned)/i,
      /(prohibit\w*|forbid\w*|may not|must not|shall not|not allowed|no)[^.]{0,40}(crawl\w*|scrap\w*|spider\w*)/i,
    ],
  },
  {
    id: "field-of-use",
    severity: "review",
    title: "Field-of-use restriction",
    why: "The grant is limited to a field, purpose, or class of user. Use outside that field is not licensed, which also means the license is not open source in the OSI sense.",
    fix: "Map your actual use against the named field. If it falls outside, seek permission or pick another dependency.",
    patterns: [
      /field of use/i,
      /only for use (in|by|with|as)/i,
      /solely for (use|the purpose)/i,
      /use (is )?limited to/i,
      /restricted to [^.]{0,40}use/i,
      // "You may use this software for research purposes only."
      // Narrow purpose list: Apache NOTICE text says "for
      // informational purposes only" and must stay CLEAR, and
      // noncommercial purposes are the noncommercial rule's job.
      /\bfor (research|academic|educational|evaluation|testing|internal|personal) purposes only\b/i,
      /\buse (this|the) (software|work|code|program)\b[^.]{0,50}\bfor [^.]{0,40}purposes only\b/i,
    ],
  },
  {
    id: "noncommercial",
    severity: "review",
    title: "Noncommercial restriction",
    why: "Commercial use is restricted or prohibited. A company shipping a product usually cannot rely on this grant.",
    fix: "Treat the dependency as unavailable for commercial use until you hold a commercial license.",
    patterns: [
      // Narrow shapes only: GPL-3 says "noncommercially" and GPL-2
      // allows an alternative "for noncommercial distribution";
      // neither is a noncommercial-use ban.
      /\bnon-?commercial (purposes?|use|only|license|licence)\b/i,
      /not for commercial/i,
      /commercial use (is )?(prohibited|not permitted|forbidden|not allowed)/i,
    ],
  },
  {
    id: "no-competing-use",
    severity: "review",
    title: "No-competing-use restriction",
    why: "The text bars competing products or services. Adopting it can limit what your own product may become.",
    fix: "Compare the clause against your product roadmap with counsel before adopting.",
    patterns: [
      /no-?competing/i,
      /may not (compete|offer a competing)/i,
      /competing (product|service|offering)/i,
      /must not compete/i,
      // "build a product that competes with the Licensor"
      /\bcompetes? with\b/i,
      /\bcompeting with\b/i,
      /(may not|must not|shall not)[^.]{0,70}\bcompet\w*/i,
    ],
  },
  {
    id: "source-available",
    severity: "review",
    title:
      "Source-available license family (BUSL, Elastic, Commons Clause, SSPL)",
    why: "Source-available terms look open but restrict production or competing use, sometimes until a change date. They are not OSI open source.",
    fix: "Read the production-use and change-date terms. Plan around the restriction or choose a standard license alternative.",
    patterns: [
      /business source license/i,
      /\bBUSL(-[0-9.]+)?\b/,
      /elastic license/i,
      /commons clause/i,
      /source-?available/i,
      /server side public license/i,
      /\bSSPL\b/,
    ],
  },
  {
    id: "mismatch",
    severity: "review",
    title: "Metadata declares a standard license but the text restricts more",
    why: "package.json, pyproject.toml, or Cargo.toml declares a standard SPDX license while the LICENSE text contains exclusions or restrictions. Anything trusting metadata alone will misreport this dependency as clean.",
    fix: "Trust the text, not the metadata. Ask the maintainer to fix the declaration, and gate on the text until they do.",
    patterns: [],
  },
  {
    id: "missing-license",
    severity: "review",
    title: "No license file found (UNKNOWN)",
    why: "Without a license file there is no grant to rely on. clausegate reports UNKNOWN as REVIEW and never guesses CLEAR.",
    fix: "Ask the maintainer to add a license file, or do not adopt the code.",
    patterns: [],
  },
  {
    id: "expired-allowlist",
    severity: "review",
    title: "Allowlist entry expired",
    why: "An allow entry past its expiry no longer suppresses the finding. Expiry forces a fresh human decision instead of a permanent silent waiver.",
    fix: "Re-review the finding. Renew the allow entry with a new expiry and rationale, or remove the dependency.",
    patterns: [],
  },
  {
    id: "invalid-allowlist",
    severity: "review",
    title: "Allowlist entry missing owner, expiry, or rationale",
    why: "Allow entries require an owner, an expiry date, and a rationale. An entry without them suppresses nothing.",
    fix: "Add owner, expiry (YYYY-MM-DD), and rationale to the allow entry in clausegate.json.",
    patterns: [],
  },
];

export function ruleById(id: string): RuleDef | undefined {
  return RULES.find((rule) => rule.id === id);
}

/** Standard SPDX identifiers that count as a clean declaration. */
export const STANDARD_SPDX = new Set([
  "MIT",
  "ISC",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "GPL-2.0",
  "GPL-2.0-only",
  "GPL-2.0-or-later",
  "GPL-3.0",
  "GPL-3.0-only",
  "GPL-3.0-or-later",
  "LGPL-2.1",
  "LGPL-2.1-only",
  "LGPL-2.1-or-later",
  "LGPL-3.0",
  "LGPL-3.0-only",
  "LGPL-3.0-or-later",
  "AGPL-3.0",
  "AGPL-3.0-only",
  "AGPL-3.0-or-later",
  "MPL-2.0",
  "Unlicense",
  "CC0-1.0",
  "0BSD",
  "Zlib",
]);

/**
 * Fingerprints of verbatim standard licenses. Detection is reported
 * as evidence; a fingerprint never suppresses a restriction finding.
 */
export const FINGERPRINTS: { kind: string; phrases: string[] }[] = [
  {
    kind: "MIT",
    phrases: [
      "Permission is hereby granted, free of charge",
      "The above copyright notice and this permission notice shall be included",
    ],
  },
  {
    kind: "Apache-2.0",
    phrases: ["Apache License", "Version 2.0, January 2004"],
  },
  {
    kind: "BSD",
    phrases: ["Redistribution and use in source and binary forms"],
  },
  {
    kind: "GPL",
    phrases: ["GNU GENERAL PUBLIC LICENSE"],
  },
  {
    kind: "LGPL",
    phrases: ["GNU LESSER GENERAL PUBLIC LICENSE"],
  },
  {
    kind: "MPL-2.0",
    phrases: ["Mozilla Public License Version 2.0"],
  },
  {
    kind: "ISC",
    phrases: [
      "Permission to use, copy, modify, and/or distribute this software",
    ],
  },
];

/**
 * Standard-clause spans that must never be flagged, stripped at
 * clause level before patterns run: only the standard span is cut,
 * the rest of the line is still scanned, so a bespoke restriction
 * sharing a line or paragraph with "AS IS" / warranty / patent
 * language is not hidden. The Apache patent-termination clause is
 * the classic false positive for exclusion scanners, and trademark
 * carve-outs ("No rights in or to the trademarks ... are granted")
 * are benign only when the object really is a trademark, trade
 * name, service mark, product name, logo, or brand.
 */
export const STANDARD_CLAUSE_STRIPS: RegExp[] = [
  /patent[^.;]{0,80}terminat\w*/gi,
  /terminat\w*[^.;]{0,80}patent/gi,
  /provided\s+"as is"/gi,
  /without warranty of any kind/gi,
  /shall not use the trade names[^.;,]*/gi,
  /does not grant permission to use the (trade ?names?|trademarks?|service marks?|product names?)(,\s*(trademarks?|service marks?|product names?|trade ?names?))*(,?\s*or\s+(product names?|trademarks?|service marks?|trade ?names?))?(\s+of the \w+)?/gi,
  /\bno rights (in or to|in|to) the (trademarks?|trade ?names?|service marks?|product names?|logos?|brands?)(\s+of [^.;,]{0,40}?)?(\s+(are|is)\s+granted)?(\s+by this licen[cs]e)?/gi,
  /\bnothing (in this licen[cs]e\s+)?grants?[^.;,]{0,60}\b(trademarks?|trade ?names?|service marks?|product names?|logos?|brands?)\b/gi,
  /\bno (trademark|trade ?name|service mark|product name|logo|brand) rights?\b[^.;,]{0,60}\b(granted|conferred)\b/gi,
];
