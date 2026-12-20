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
 * hides. Patterns are verb frames, not sentence templates: a
 * prohibition or exclusion verb frame combined with its object
 * (a named party, training/AI/crawl activity, commercial use, a
 * field of use), in either word order. They run per sentence
 * segment (wrapped lines joined to the sentence or paragraph end
 * in scan.ts) over license-like files only. Standard-clause spans
 * (for example the Apache patent-termination clause) and benign
 * double negations ("nothing in this license prohibits ...") are
 * stripped at clause level in scan.ts, so verbatim MIT/Apache/BSD/
 * GPL text stays CLEAR without hiding a bespoke restriction that
 * shares the line or paragraph.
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
      // Subject frames: the banned party is the sentence subject,
      // not a generic "you". The subject must be a capitalized
      // name (generic subjects like You / Licensee / This / The
      // are excluded so GPL "You may not copy ..." and Apache
      // trademark language stay CLEAR).
      // "Northwind Model Labs is not eligible to use this software."
      // "Globex Inc. is not entitled to access the code."
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone|Redistribution|Sublicensing|Commercial|Automated|Training|Scraping|Crawling)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|are) not (?:eligible|entitled|licensed|permitted|allowed|authorized) (?:to|under|for)\b/,
      // "Northwind is barred/banned/excluded/prohibited from using..."
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|are) (?:barred|banned|excluded|prohibited|forbidden) from (?:using|accessing|copying|distributing|this|the)\b/,
      // "Northwind Model Labs is not covered by this license."
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|are) not covered by (?:this|the) (?:licen[cs]e|grant)\b/,
      // "Northwind is not a licensee / not a permitted user."
      /(?<![\w.])(?!(?:This|The|It|You|Licensee|Licensor)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|are) not an? (?:licensee|permitted user|authorized user)\b/,
      // "This license does not cover / extend to / include /
      // apply to Northwind Model Labs." The object must be a
      // capitalized name, not "the software" or "any work".
      /\b(?:licen[cs]e|grant|permission) (?:does|shall|will) not (?:cover|extend to|include|apply to)\s+(?!(?:the|a|an|any|all|use|works?|software|code|program)\b)[A-Z][\w&.'-]*/,
      // "Use by Northwind Model Labs is strictly prohibited."
      // "Use of this software by Globex is not permitted."
      /\b(?:[Uu]se|[Aa]ccess)(?: of [^.]{0,40}?)? by [A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} is (?:strictly )?(?:prohibited|forbidden|not permitted|not allowed|banned)\b/,
      // "Northwind Model Labs may/shall/must not use, copy, or
      // distribute this software." Named subject only: GPL's
      // "You may not propagate/copy ..." never matches.
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone|Contributors?|Scrapers?|Crawlers?|Bots?|Spiders?|Harvesters?)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:may|shall|must|will) not (?:use|copy|distribute|access|modify|download|install|run)\b/,
      // "Northwind is prohibited/forbidden/not permitted to use..."
      /(?<![\w.])(?!(?:This|The|It|You|Use|Software|Program|Work|Code|License|Licence|Grant|Permission|Licensee|Licensor|Users?|Recipients?|Anyone)\b)[A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3} (?:is|are) (?:strictly )?(?:prohibited|forbidden|not permitted|not allowed) (?:to|from)\b/,
      // List frame: "The following parties are not licensed:
      // Northwind Model Labs." (list may wrap to the next line;
      // sentence segmentation keeps colon lists together).
      /\bthe following (?:parties|entities|organizations|organisations|companies|persons|users) (?:are|is) (?:not licensed|not permitted|not allowed|excluded|prohibited|barred|banned)\b/i,
      /\b(?:parties|entities|organizations|organisations|companies) (?:are|is) (?:excluded|prohibited|barred|banned|not licensed)\s*:/i,
      // "No license is granted to Northwind" / "no rights are
      // granted to Northwind" with a capitalized party (the
      // lowercase and infinitive-guarded shapes are above).
      /\bno (?:rights|license|permission) (?:is|are) granted to\s+(?!(?:the|a|an|any)\b)[A-Z][\w&.'-]*/,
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
      // Prohibition verb frame x AI/training object, both word
      // orders, in one sentence. Objects: training data, train*,
      // machine learning, artificial intelligence, AI, dataset,
      // fine-tuning, distillation, neural networks. "training
      // materials/documentation" (benign docs) is not an object.
      // "Do not use this project as training data."
      // "This software must not be incorporated into any AI system."
      // "Use of this software for machine learning is prohibited."
      // Prohibition context is also gated in scan.ts, and benign
      // double negations are stripped before patterns run.
      /\b(do not|must not|shall not|may not|never|prohibit\w*|forbid\w*|not permitted|not allowed|not be used|no use)\b[^.]{0,80}\b(training data|training purposes?|training(?!\s+(materials?|documentation|courses?|sessions?|videos?))|train(?:s|ed)?|machine learning|artificial intelligence|AI|datasets?|fine-?tun\w*|distill\w*|neural networks?)\b/i,
      /\b(training data|training purposes?|machine learning|artificial intelligence|AI|datasets?|fine-?tun\w*|distill\w*|neural networks?)\b[^.]{0,60}\b(prohibit\w*|forbid\w*|not permitted|not allowed|banned|may not|must not|shall not)\b/i,
      // "not for use in training / machine learning / AI systems"
      /\bnot for use in (training|machine learning|artificial intelligence|AI)\b/i,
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
      // Prohibition verb frame x crawl object, both word orders.
      /(crawl\w*|scrap\w*|spider\w*|harvest\w*|automated (access|means|tools?))[^.]{0,60}(prohibit\w*|forbid\w*|not permitted|not allowed|may not|must not|shall not|banned)/i,
      /\b(do not|must not|shall not|may not|never|prohibit\w*|forbid\w*|not permitted|not allowed|no)\b[^.]{0,60}(crawl\w*|scrap\w*|spider\w*|harvest\w*|automated (access|means|tools?))/i,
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
      // "For personal use only." / "internal use only" /
      // "for educational use only" (use-only frame).
      /\b(?:for )?(personal|internal|educational|research|academic|evaluation|testing) use only\b/i,
      // User-class frame: "licensed only to non-profit
      // organizations", "only academic institutions may use".
      /\blicensed only to (non-?profit|non-?commercial|academic|educational)\b/i,
      /\bonly (non-?profit|non-?commercial|academic|educational) (organizations|organisations|entities|institutions|users) (may|can) use\b/i,
      // Field frame: "licensed for use in healthcare
      // applications only".
      /\b(licensed|granted) for use in [^.]{0,50}\bonly\b/i,
      /\bfor use in [^.]{0,40} (applications|settings|environments|systems) only\b/i,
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
      /commercial use (is )?(strictly )?(prohibited|not permitted|forbidden|not allowed)/i,
      // CC BY-NC frame: "You may not use the material for
      // commercial purposes." Prohibition verb + commercial
      // object; CC0's "for any purposes, including commercial
      // purposes" has no prohibition verb and stays CLEAR.
      /\b(may|shall|must|will) not use\b[^.]{0,60}\bfor commercial (purposes?|use|gain|advantage)\b/i,
      /\bnot (to be )?used for commercial (purposes?|use)\b/i,
      /\bcommercial (purposes?|use) (is|are) (strictly )?(prohibited|not permitted|forbidden|not allowed)\b/i,
      // User-class frame: "Non-commercial entities only may use
      // this software." GPL-2's "allowed only for noncommercial
      // distribution" is not an entities/use-only frame.
      /\bnon-?commercial (entities|organizations|organisations|companies|users|use|purposes?) only\b/i,
      /\bonly (for )?non-?commercial (use|purposes?|entities|organizations|organisations)\b/i,
      // "Use by for-profit companies is not permitted."
      /\buse by for-?profit\b[^.]{0,50}\b(not permitted|prohibited|forbidden|not allowed)\b/i,
      /\bfor-?profit (companies|entities|organizations|organisations) (are|is) not (eligible|licensed|permitted|allowed)\b/i,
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
      // Production/hosted-service gates that travel with
      // source-available terms, whatever the family name is.
      /\b(may|shall|must) not (offer|provide|make available)\b[^.]{0,60}\b(hosted|managed|cloud) service\b/i,
      /\bproduction use requires (a )?(commercial|paid|separate) (license|licence|subscription|agreement)\b/i,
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
  // Trademark/patent carve-outs are benign only when the object
  // really is a trademark, trade name, service mark, product
  // name, logo, brand, or patent portfolio. The object must sit
  // in the object slot of the frame, so "does not grant any
  // rights to use the software" and "does not grant any rights
  // to Northwind" are never stripped.
  // "does not grant permission to use the trade names, ..."
  // "does not grant any rights to use the Licensor's trademarks"
  // "does not grant any rights in the trademarks, service marks,
  // or logos of any Contributor" (MPL-2.0)
  // "does not grant any rights to the Licensor's patent portfolio"
  /does not grant (any )?(rights|permission|a license|the license)?\s*(to use |in or to |in |to |under )?(the )?(licensor'?s |author'?s |contributor'?s |owner'?s |copyright holder'?s )?(trade ?names?|trademarks?|service marks?|product names?|logos?|brands?|patent portfolio|patents?)(,\s*(trademarks?|service marks?|product names?|trade ?names?|logos?|brands?))*(,?\s*or\s+(product names?|trademarks?|service marks?|trade ?names?|logos?|brands?))?(\s+of [^.;,]{0,40})?/gi,
  /\bno rights (in or to|in|to) the (trademarks?|trade ?names?|service marks?|product names?|logos?|brands?|patent portfolio|patents?)(\s+of [^.;,]{0,40}?)?(\s+(are|is)\s+granted)?(\s+by this licen[cs]e)?/gi,
  /\bnothing (in this licen[cs]e\s+)?grants?[^.;,]{0,60}\b(trademarks?|trade ?names?|service marks?|product names?|logos?|brands?)\b/gi,
  // "No trademark or patent rights held by Affirmer are waived" (CC0)
  /\bno (trademark|trade ?name|service mark|product name|logo|brand)( or patent)? rights?\b[^.;,]{0,60}\b(granted|conferred|waived)\b/gi,
  // "may/shall/must not use the trademarks/trade names ..."
  /\b(may|shall|must) not use the (trade ?names?|trademarks?|service marks?|product names?|logos?|brands?)\b[^.;,]*/gi,
  // Benign double negations: a clause that says the license does
  // NOT prohibit/restrict/limit something is a permission, not a
  // ban. Strip to the end of the clause (semicolon keeps a
  // following contrast clause scannable).
  // "Nothing in this license prohibits use for machine learning."
  // "This license does not prohibit commercial use."
  /\bnothing in this licen[cs]e (prohibits|restricts|limits|prevents|bars)\b[^.;]*/gi,
  /\bdoes not (prohibit|restrict|limit|prevent|bar)\b[^.;]*/gi,
  /\bnot intended to (prohibit|restrict|limit|prevent)\b[^.;]*/gi,
];
