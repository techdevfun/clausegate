import {
  existsSync,
  lstatSync,
  readFileSync,
  readdirSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, relative } from "node:path";
import {
  FINGERPRINTS,
  RULES,
  STANDARD_CLAUSE_STRIPS,
  STANDARD_SPDX,
  ruleById,
  type Severity,
} from "./rules.js";

export type Verdict = "EXCLUDED" | "REVIEW" | "CLEAR";

export interface Finding {
  rule: string;
  severity: Severity;
  file: string;
  line: number;
  excerpt: string;
  message: string;
  party?: string;
}

export interface AllowedFinding extends Finding {
  owner: string;
  expiry: string;
  rationale: string;
}

export interface DeclaredLicense {
  file: string;
  line: number;
  value: string;
  standard: boolean;
}

export interface ScanResult {
  root: string;
  verdict: Verdict;
  findings: Finding[];
  allowed: AllowedFinding[];
  filesScanned: number;
  licenseFiles: string[];
  manifests: string[];
  declared: DeclaredLicense[];
  detected: { file: string; kind: string }[];
  party: string | null;
  partyExcluded: boolean;
}

export interface ScanOptions {
  exclude?: string[];
  /** Directory names to scan even though they are skipped by default. */
  include?: string[];
  policyPath?: string;
  party?: string;
  today?: string;
}

const DEFAULT_SKIP = new Set([".git", "node_modules", "dist", "vendor"]);
const LICENSE_RE = /^(LICENSE|LICENCE|COPYING|NOTICE)([.\-_].*)?$/i;
const PRESENCE_RE = /^(LICENSE|LICENCE|COPYING)([.\-_].*)?$/i;
const MANIFESTS = new Set(["package.json", "pyproject.toml", "Cargo.toml"]);
const MAX_BYTES = 1024 * 1024;

function excerptOf(line: string): string {
  const trimmed = line.trim().replace(/\s+/g, " ");
  return trimmed.length > 140 ? trimmed.slice(0, 137) + "..." : trimmed;
}

const GENERIC_SUBJECTS = new Set([
  "This",
  "The",
  "It",
  "You",
  "Use",
  "Software",
  "Program",
  "Work",
  "Code",
  "License",
  "Licence",
  "Grant",
  "Permission",
  "Licensee",
  "Licensor",
  "User",
  "Users",
  "Recipient",
  "Recipients",
  "Anyone",
  "Contributor",
  "Contributors",
  "Businesses",
  "Companies",
  "Enterprises",
  "Corporations",
  "Customers",
  "Clients",
  "Organizations",
  "Organisations",
  "Entities",
  "Others",
  "Commercial",
  "Corporate",
  "Enterprise",
  "Business",
]);

function extractParty(line: string): string | undefined {
  const name = String.raw`"?([A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3})`;
  const patterns = [
    // Indirect-use frame: "may not be used by or on behalf of
    // Northwind ...", "use on behalf of Northwind is
    // prohibited", "no person may use ... for the benefit of
    // Northwind". The party after the preposition is the
    // excluded one, even when another name is the subject
    // ("Globex may not use on behalf of Northwind").
    new RegExp(String.raw`\b(?:on behalf of|for the benefit of)\s+` + name),
    // Void-as-to frame: "this license is void as to Northwind",
    // "shall be void with respect to Northwind".
    new RegExp(
      String.raw`\bvoid (?:as to|with respect to|in respect of|as against|for)\s+` +
        name,
    ),
    // Rights-subject negated-extend/cover: "rights under this
    // license do not extend to Northwind", "the rights granted
    // herein do not cover Northwind".
    new RegExp(
      String.raw`\b(?:[Rr]ights?|[Gg]rant|[Ll]icen[cs]e|[Pp]ermission)\b[^.]{0,60}\bnot (?:extend to|apply to|cover)\s+` +
        name,
    ),
    new RegExp(
      String.raw`(?:[Ee]xcluded|[Pp]rohibited|[Dd]enied) [Pp]art(?:y|ies)\s*(?:is|are|:|-)?\s*` +
        name,
    ),
    // "The following parties are not licensed: Northwind ..."
    // and the denial/ineligibility list predicates, with the
    // names after a colon, optionally as bullet items.
    new RegExp(
      String.raw`\b[Ff]ollowing (?:parties|entities|organizations|organisations|companies|persons|users) (?:are|is) (?:not licensed|not permitted(?: users?)?|not allowed|not authori[sz]ed(?: users?)?|excluded|prohibited|barred|banned|denied(?: a licen[cs]e| access)?|refused(?: a licen[cs]e)?|ineligible|not eligible)\b[^:]{0,60}:\s*-?\s*` +
        name,
    ),
    // "The parties listed below are not permitted users ...: X"
    new RegExp(
      String.raw`\b(?:[Pp]arties|[Ee]ntities|[Oo]rganizations|[Oo]rganisations|[Cc]ompanies)(?: listed below| named below)? (?:are|is) (?:not permitted users?|not authori[sz]ed users?|denied a licen[cs]e|denied access|ineligible)\b[^:]{0,60}:\s*-?\s*` +
        name,
    ),
    // List frame with a prohibition verb: "The following
    // entities shall/may/must not use this software: - X"
    new RegExp(
      String.raw`\b[Ff]ollowing (?:parties|entities|organizations|organisations|companies|persons|users) (?:shall|may|must|will) not (?:use|access|copy|distribute|download|install|run|exercise|be licen[cs]ees?)\b[^:]{0,80}:\s*-?\s*` +
        name,
    ),
    new RegExp(
      String.raw`\b(?:[Pp]arties|[Ee]ntities|[Oo]rganizations|[Oo]rganisations|[Cc]ompanies|[Pp]ersons|[Uu]sers) (?:that|who) (?:shall|may|must|will) not (?:use|access|copy|distribute)\b[^:]{0,80}:\s*-?\s*` +
        name,
    ),
    // Bare list frame: "The following may not use this
    // software: - Northwind ..." (no list noun).
    new RegExp(
      String.raw`\b[Ff]ollowing (?:shall|may|must|will) not (?:use|access|copy|distribute|download|install|run)\b[^:]{0,80}:\s*-?\s*` +
        name,
    ),
    new RegExp(
      String.raw`\b[Ff]ollowing (?:are|is) (?:not licen[cs]ed|not permitted|not allowed|not authori[sz]ed|excluded|prohibited|barred|banned|denied|refused|ineligible|not eligible)\b[^:]{0,80}:\s*-?\s*` +
        name,
    ),
    // "No licence/license/rights is/are extended to Northwind."
    new RegExp(
      String.raw`\b[Nn]o (?:licen[cs]e|rights|permission|grant) (?:is|are) extended to\s+` +
        name,
    ),
    new RegExp(
      String.raw`\b(?:licen[cs]e|rights|permission) (?:is|are) not extended to\s+` +
        name,
    ),
    // Personnel subject: "Use by employees/staff of Northwind
    // is prohibited." / "Employees of Northwind are not
    // permitted ..." The extracted party is the named company.
    new RegExp(
      String.raw`\b(?:[Uu]se|[Aa]ccess)(?: of [^.]{0,40}?)? by (?:the )?(?:employees|staff|personnel|contractors|agents|representatives|officers|directors) of\s+` +
        name,
    ),
    new RegExp(
      String.raw`\b(?:[Ee]mployees|[Ss]taff|[Pp]ersonnel|[Cc]ontractors|[Aa]gents|[Rr]epresentatives) of\s+` +
        name,
    ),
    // Compound subject anywhere in the sentence: "Northwind
    // Model Labs and its affiliates/subsidiaries are
    // ineligible ..." The extracted party is the original name.
    new RegExp(
      name +
        String.raw` and (?:its|their) (?:affiliates|subsidiaries|parents?|parent companies|affiliated companies) (?:is|are|was|were|has|have|agree|agrees|shall|will|must|may|receive|receives)\b`,
    ),
    // "must not be made available to Northwind ..."
    new RegExp(String.raw`\bnot be made available to\s+` + name),
    // Negated-permit object: "does not permit Northwind to use"
    new RegExp(
      String.raw`\b(?:[Dd]oes|do|shall|will) not (?:permit|allow|authori[sz]e)\s+` +
        name +
        String.raw` to (?:use|access|copy|distribute)`,
    ),
    new RegExp(
      String.raw`\b[Nn]othing (?:herein|in this (?:licen[cs]e|agreement|document)) (?:permits|allows|authori[sz]es)\s+` +
        name +
        String.raw` to (?:use|access|copy|distribute)`,
    ),
    // Label lists: "denied a license: - X", "not permitted
    // users: X", "ineligible parties: X".
    new RegExp(
      String.raw`\b(?:[Dd]enied|[Rr]efused) (?:a )?(?:licen[cs]e|access)\s*:\s*-?\s*` +
        name,
    ),
    new RegExp(
      String.raw`\b(?:[Nn]ot permitted|[Nn]ot authori[sz]ed|[Ii]neligible|[Dd]enied|[Rr]efused|[Ee]xcluded|[Pp]rohibited) (?:parties|users|entities|organizations|organisations|companies|persons)\s*:\s*-?\s*` +
        name,
    ),
    // Grant carve-out prepositions: "licensed to all users other
    // than Northwind ...", "excepting Northwind", "but not X".
    new RegExp(String.raw`\b(?:other than|excepting|but not)\s+` + name),
    // "A license/access is denied to Northwind ..."
    new RegExp(
      String.raw`\b(?:licen[cs]e|access|rights|permission) (?:is|are|was|were) (?:denied|refused) to\s+` +
        name,
    ),
    // "Use by Northwind Model Labs is strictly prohibited."
    new RegExp(
      String.raw`\b(?:[Uu]se|[Aa]ccess)(?: of [^.]{0,40}?)? by\s+` + name,
    ),
    // "This license does not cover/extend to/include Northwind."
    new RegExp(
      String.raw`\b(?:[Ll]icen[cs]e|[Gg]rant|[Pp]ermission) (?:does|shall|will) not (?:cover|extend to|include|apply to)\s+` +
        name,
    ),
    new RegExp(
      String.raw`(?:granted|licensed|apply|extend|available) to\s+` + name,
    ),
    new RegExp(String.raw`\bwith the exception of\s+` + name),
    new RegExp(String.raw`\bexcludes\s+` + name),
    new RegExp(String.raw`\bdoes not grant[^.]{0,60}\bto\s+` + name),
    new RegExp(String.raw`\bexcept (?:for )?` + name),
    // No-rights verb synonyms: "Northwind acquires/obtains/
    // holds no rights under this license", "X is granted no
    // rights", "no rights are acquired by Northwind".
    new RegExp(
      String.raw`\b[Nn]o (?:rights?|licen[cs]e|permission|grant)(?: under (?:this|the) (?:licen[cs]e|agreement)| herein)? (?:is|are|shall be|will be) (?:acquired|obtained|held|gained|granted|received) by\s+` +
        name,
    ),
    // Withheld frame: "all rights are withheld from
    // Northwind ...", "rights under this license are
    // withheld from Globex".
    new RegExp(String.raw`\bwithheld from\s+` + name),
    // Subject frames: "<Party> is not eligible / is barred from /
    // may not use / is not covered by / is not a licensee ..."
    // and "<Party> and its affiliates are excluded from ..."
    /^"?([A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3}?)(?: and (?:its|their) (?:affiliates|subsidiaries|parents?|parent companies|affiliated companies))?\s+(?:(?:is|are|was|were|has been|have been) (?:not (?:eligible|entitled|licensed|permitted|allowed|authori[sz]ed|covered|within the scope)|barred|banned|excluded|prohibited|forbidden|ineligible|denied|refused)|(?:may|shall|must|will) not (?:use|copy|distribute|access|modify|download|install|run|benefit from (?:this|the) (?:software|code|work|program|library|licen[cs]e|grant))|(?:shall|will|must) receive no (?:rights|licen[cs]e|permission|grant)|receives? no (?:rights|licen[cs]e|permission|grant)|(?:acquires?|obtains?|holds?|gains?|gets?|takes?) no (?:rights?|licen[cs]e|permission|grant)|(?:is|are) granted no (?:rights?|licen[cs]e|permission|grant)|(?:shall|will|must|may) (?:acquire|obtain|hold|gain|get|take|receive) no (?:rights?|licen[cs]e|permission|grant)|(?:shall|will|must|may) not be an? (?:licen[cs]ee|permitted user|authori[sz]ed user)|(?:may|shall|must|will) not exercise (?:any|the|all) (?:of the )?rights?|(?:has|have) no (?:right|rights|licen[cs]e|permission) (?:to|under|in)|(?:shall|will|must) have no (?:right|rights|licen[cs]e|permission) (?:to|under|in|herein)|(?:agree|agrees|covenant|covenants|undertake|undertakes|promise|promises) not to (?:use|access|copy|distribute)|(?:shall|will|must) refrain from (?:using|accessing|copying|distributing))/,
    // Possessive personnel subject: "Northwind's employees may
    // not use ..." The extracted party is the original name.
    /^"?([A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3}?)'s (?:employees|staff|personnel|contractors|agents) (?:may|shall|must|will) not (?:use|access|copy|distribute)/,
    // Denial subject not at the sentence start: "Under these
    // terms, Northwind Model Labs is ineligible for a license."
    // Generic subjects are filtered after the match.
    /\b([A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3}?) (?:is|are|was|were|has been|have been) (?:ineligible|denied|refused)\b/,
    /\b([A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3}?) (?:shall|will|must) receive no (?:rights|licen[cs]e|permission|grant)\b/,
    // Lowercase party after a grant-to-everyone shape.
    /\bexcept (?:for )?([a-z][\w&.'-]*(?: [a-z][\w&.'-]*){0,3}?)(?:\.|,| and\b| or\b|$)/,
  ];
  for (const pattern of patterns) {
    const match = line.match(pattern);
    if (match?.[1]) {
      // A name token can swallow the sentence-ending period and
      // the next capitalized word ("Labs. This ..."); cut there.
      const party = (match[1].split(". ")[0] as string).replace(/[.,;:]$/, "");
      if (GENERIC_SUBJECTS.has(party.split(" ")[0] as string)) continue;
      return party;
    }
  }
  return undefined;
}

/**
 * Cut standard-clause spans (AS IS, without warranty, patent
 * termination, trademark carve-outs) out of the text, then scan
 * what remains. A restriction sharing the line or paragraph with a
 * standard clause is still seen; the standard clause itself is not
 * flagged. Never returns an empty verdict for the whole line just
 * because a standard phrase appears somewhere in it.
 */
function stripStandardClauses(text: string): string {
  let out = text;
  for (const strip of STANDARD_CLAUSE_STRIPS) {
    out = out.replace(strip, " ");
  }
  return out;
}

function matchingRules(text: string): string[] {
  const scanned = stripStandardClauses(text);
  const matched: string[] = [];
  for (const rule of RULES) {
    if (rule.patterns.length === 0) continue;
    // The AI-training rule needs prohibition context so a benign
    // mention of training in a grant does not flag.
    if (rule.id === "ai-training-ban") {
      const prohibits =
        /(do not|may not|must not|shall not|never|prohibit\w*|forbid\w*|not permitted|not allowed|not authori[sz]ed|unauthori[sz]ed|no authori[sz]ation|not be used|not for use in|no use\b|no [^.]{0,30}(training|distillation)|opts?[ -]?out|rights?\b[^.]{0,80}\breserved\b|reserv\w*[^.]{0,30}rights\b|without (prior )?(written )?permission|excluded|banned|(?:agree|agrees|covenant|covenants|undertake|undertakes|promise|promises) (?:not to|to not)|(?:does|do|shall|will) not (?:permit|allow|authori[sz]e)|nothing (?:herein|in this (?:licen[cs]e|agreement|document)) (?:permits|allows|authori[sz]es)|refrain\w* from|no part of)/i.test(
          scanned,
        );
      if (!prohibits) continue;
    }
    if (rule.patterns.some((re) => re.test(scanned))) matched.push(rule.id);
  }
  return matched;
}

interface Segment {
  text: string;
  /** 1-based line where the sentence starts. */
  line: number;
  paragraph: number;
}

const ABBREVIATIONS = new Set([
  "e.g",
  "i.e",
  "etc",
  "vs",
  "inc",
  "corp",
  "ltd",
  "co",
  "no",
  "fig",
  "sec",
  "al",
]);

/**
 * Split license text into sentence segments. Wrapped lines are
 * joined within their paragraph until a sentence terminator or a
 * blank line, however many lines that takes (a fixed two- or
 * three-line window misses a clause wrapped at 80 columns over
 * four or more lines). Colon lists stay in one segment, so
 * "The following parties are not licensed:" keeps the party named
 * on the next line. Each segment keeps the line it starts on, so
 * findings report the clause's first line.
 */
function segmentsOf(text: string): Segment[] {
  const lines = text.split(/\r?\n/);
  const segments: Segment[] = [];
  let paragraph = -1;
  let parts: { text: string; line: number }[] = [];
  const flush = (): void => {
    if (parts.length === 0) return;
    paragraph += 1;
    let joined = "";
    const starts: { offset: number; line: number }[] = [];
    for (const part of parts) {
      if (joined.length > 0) joined += " ";
      starts.push({ offset: joined.length, line: part.line });
      joined += part.text;
    }
    const lineAt = (offset: number): number => {
      let line = starts[0]?.line ?? 1;
      for (const start of starts) {
        if (start.offset <= offset) line = start.line;
      }
      return line;
    };
    let begin = 0;
    const boundary = /[.!?]+["')\]]*(?=\s+[A-Z"'(]|\s*$)/g;
    let match: RegExpExecArray | null;
    while ((match = boundary.exec(joined)) !== null) {
      const end = match.index + match[0].length;
      const before = joined.slice(begin, match.index);
      const lastWord = (before.split(/\s+/).pop() ?? "").toLowerCase();
      // "Globex Inc. is ..." and "U.S. Government" are not
      // sentence ends; a single capital is an initial.
      if (
        ABBREVIATIONS.has(lastWord) ||
        /^[a-z]$/.test(lastWord) ||
        /^[a-z](\.[a-z])+$/.test(lastWord)
      ) {
        continue;
      }
      const sentence = joined.slice(begin, end).trim();
      if (sentence) {
        segments.push({
          text: sentence,
          line: lineAt(begin + joined.slice(begin).search(/\S/)),
          paragraph,
        });
      }
      begin = end;
    }
    const rest = joined.slice(begin).trim();
    if (rest) {
      segments.push({
        text: rest,
        line: lineAt(begin + joined.slice(begin).search(/\S/)),
        paragraph,
      });
    }
    parts = [];
  };
  lines.forEach((raw, index) => {
    const trimmed = raw.trim().replace(/\s+/g, " ");
    if (trimmed === "") {
      flush();
      return;
    }
    // A short heading line with no terminator ("Restrictions")
    // must not merge into the first sentence after it and shift
    // that sentence's start line. Narrow on purpose: at most
    // three words, no clause keywords, next line capitalized.
    const prev = parts[parts.length - 1];
    if (prev && /^[A-Z]/.test(trimmed)) {
      const words = prev.text.split(" ");
      const headingLike =
        words.length <= 3 &&
        !/[.,;:]$/.test(prev.text) &&
        !/\b(use|grant\w*|cover\w*|exclud\w*|licen[cs]e|rights|may|shall|must|not|prohibit\w*|train\w*|crawl\w*|commercial|only|except|following|part\w+|for|to|of|the|a|an|and|or|with|by|in|on|under|as|is|are|be)\b/i.test(
          prev.text,
        );
      if (headingLike) flush();
    }
    parts.push({ text: trimmed, line: index + 1 });
  });
  flush();
  return segments;
}

/** Scan one license-like text. Exported for unit tests. */
export function scanLicenseText(file: string, text: string): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>();
  for (const segment of segmentsOf(text)) {
    for (const ruleId of matchingRules(segment.text)) {
      const rule = RULES.find((candidate) => candidate.id === ruleId);
      if (!rule) continue;
      const party =
        rule.id === "excluded-party" ? extractParty(segment.text) : undefined;
      // One clause, one finding: the same rule restated in the
      // same paragraph (for excluded-party, about the same party)
      // is reported once, at its first sentence.
      const key = [
        segment.paragraph,
        rule.id,
        rule.id === "excluded-party" ? (party ?? "").toLowerCase() : "",
      ].join("|");
      if (seen.has(key)) continue;
      seen.add(key);
      const finding: Finding = {
        rule: rule.id,
        severity: rule.severity,
        file,
        line: segment.line,
        excerpt: excerptOf(segment.text),
        message: rule.title,
      };
      if (party) finding.party = party;
      findings.push(finding);
    }
  }
  findings.sort((a, b) => a.line - b.line || a.rule.localeCompare(b.rule));
  return findings;
}

export function detectFingerprint(text: string): string | null {
  for (const fp of FINGERPRINTS) {
    if (fp.phrases.every((phrase) => text.includes(phrase))) return fp.kind;
  }
  return null;
}

function lineOf(text: string, needle: string): number {
  const index = text.indexOf(needle);
  if (index < 0) return 1;
  return text.slice(0, index).split("\n").length;
}

/** Parse a declared license from a manifest. Exported for tests. */
export function parseDeclared(
  file: string,
  text: string,
): DeclaredLicense | null {
  const name = basename(file);
  let value: string | null = null;
  let needle = "";
  if (name === "package.json") {
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const raw = parsed["license"];
      if (typeof raw === "string") value = raw;
      else if (raw && typeof raw === "object") {
        const type = (raw as Record<string, unknown>)["type"];
        if (typeof type === "string") value = type;
      }
      needle = '"license"';
    } catch {
      return null;
    }
  } else if (name === "pyproject.toml") {
    const match = text.match(
      /^\s*license\s*=\s*(?:\{\s*text\s*=\s*)?"([^"]+)"/m,
    );
    if (match?.[1]) {
      value = match[1];
      needle = match[0];
    }
  } else if (name === "Cargo.toml") {
    const match = text.match(/^\s*license\s*=\s*"([^"]+)"/m);
    if (match?.[1]) {
      value = match[1];
      needle = match[0];
    }
  }
  if (!value) return null;
  const clean = value.trim().replace(/^\(|\)$/g, "");
  return {
    file,
    line: lineOf(text, needle),
    value: clean,
    standard: STANDARD_SPDX.has(clean),
  };
}

interface WalkResult {
  licenseFiles: string[];
  presenceFiles: string[];
  manifests: string[];
}

function walk(root: string, skip: Set<string>): WalkResult {
  const out: WalkResult = {
    licenseFiles: [],
    presenceFiles: [],
    manifests: [],
  };
  const visit = (dir: string): void => {
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const entry of entries.sort()) {
      const full = join(dir, entry);
      let stat;
      try {
        stat = lstatSync(full);
      } catch {
        continue;
      }
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        if (!skip.has(entry)) visit(full);
      } else if (stat.isFile() && stat.size <= MAX_BYTES) {
        const rel = relative(root, full) || entry;
        if (LICENSE_RE.test(entry)) out.licenseFiles.push(rel);
        if (PRESENCE_RE.test(entry)) out.presenceFiles.push(rel);
        if (MANIFESTS.has(entry)) out.manifests.push(rel);
      }
    }
  };
  visit(root);
  return out;
}

/** True only for a real calendar date in YYYY-MM-DD form. */
export function isRealDate(value: string): boolean {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(value);
  if (!match) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  const date = new Date(Date.UTC(year, month - 1, day));
  return (
    date.getUTCFullYear() === year &&
    date.getUTCMonth() === month - 1 &&
    date.getUTCDate() === day
  );
}

interface AllowEntry {
  rule?: unknown;
  file?: unknown;
  party?: unknown;
  owner?: unknown;
  expiry?: unknown;
  rationale?: unknown;
}

function applyPolicy(
  root: string,
  findings: Finding[],
  options: ScanOptions,
): { findings: Finding[]; allowed: AllowedFinding[] } {
  const policyPath = options.policyPath ?? join(root, "clausegate.json");
  if (!existsSync(policyPath)) return { findings, allowed: [] };
  const relPolicy = relative(root, policyPath) || "clausegate.json";
  let allow: AllowEntry[] = [];
  try {
    const parsed = JSON.parse(readFileSync(policyPath, "utf8")) as {
      allow?: unknown;
    };
    if (Array.isArray(parsed.allow)) allow = parsed.allow as AllowEntry[];
  } catch {
    return {
      findings: [
        ...findings,
        {
          rule: "invalid-allowlist",
          severity: "review",
          file: relPolicy,
          line: 1,
          excerpt: "clausegate.json is not valid JSON",
          message: ruleById("invalid-allowlist")?.title ?? "Invalid policy",
        },
      ],
      allowed: [],
    };
  }
  const today = options.today ?? new Date().toISOString().slice(0, 10);
  const kept: Finding[] = [];
  const allowed: AllowedFinding[] = [];
  const extra: Finding[] = [];
  for (const finding of findings) {
    const entry = allow.find(
      (candidate) =>
        candidate.rule === finding.rule &&
        (typeof candidate.file !== "string" ||
          finding.file === candidate.file ||
          finding.file.startsWith(candidate.file)) &&
        (typeof candidate.party !== "string" ||
          (finding.party ?? finding.excerpt)
            .toLowerCase()
            .includes(candidate.party.toLowerCase())),
    );
    if (!entry) {
      kept.push(finding);
      continue;
    }
    const owner = typeof entry.owner === "string" ? entry.owner : "";
    const expiry = typeof entry.expiry === "string" ? entry.expiry : "";
    const rationale =
      typeof entry.rationale === "string" ? entry.rationale : "";
    if (!owner || !isRealDate(expiry) || !rationale) {
      kept.push(finding);
      extra.push({
        rule: "invalid-allowlist",
        severity: "review",
        file: relPolicy,
        line: 1,
        excerpt: `allow entry for ${finding.rule} in ${finding.file}`,
        message: ruleById("invalid-allowlist")?.title ?? "Invalid allow",
      });
    } else if (expiry < today) {
      kept.push(finding);
      extra.push({
        rule: "expired-allowlist",
        severity: "review",
        file: relPolicy,
        line: 1,
        excerpt: `allow entry for ${finding.rule} expired ${expiry} (owner ${owner})`,
        message: ruleById("expired-allowlist")?.title ?? "Expired allow",
      });
    } else {
      allowed.push({ ...finding, owner, expiry, rationale });
    }
  }
  return { findings: [...kept, ...extra], allowed };
}

export function verdictOf(findings: Finding[]): Verdict {
  if (findings.some((finding) => finding.severity === "excluded")) {
    return "EXCLUDED";
  }
  return findings.length > 0 ? "REVIEW" : "CLEAR";
}

export function exitCodeOf(verdict: Verdict): number {
  return verdict === "CLEAR" ? 0 : verdict === "EXCLUDED" ? 1 : 2;
}

export function scanTree(root: string, options: ScanOptions = {}): ScanResult {
  const skip = new Set([...DEFAULT_SKIP, ...(options.exclude ?? [])]);
  for (const included of options.include ?? []) skip.delete(included);
  const walked = walk(root, skip);
  let findings: Finding[] = [];
  const detected: { file: string; kind: string }[] = [];
  const findingsByDir = new Map<string, Finding[]>();

  for (const rel of walked.licenseFiles) {
    const text = readFileSync(join(root, rel), "utf8");
    const kind = detectFingerprint(text);
    if (kind) detected.push({ file: rel, kind });
    const found = scanLicenseText(rel, text);
    findings.push(...found);
    const dir = dirname(rel);
    findingsByDir.set(dir, [...(findingsByDir.get(dir) ?? []), ...found]);
  }

  const declared: DeclaredLicense[] = [];
  for (const rel of walked.manifests) {
    const text = readFileSync(join(root, rel), "utf8");
    const parsed = parseDeclared(rel, text);
    if (parsed) declared.push(parsed);
  }

  // Mismatch: standard SPDX declared, bespoke restriction in text.
  for (const decl of declared) {
    const dir = dirname(decl.file);
    const textFindings = findingsByDir.get(dir) ?? [];
    if (/LicenseRef-/.test(decl.value)) {
      findings.push({
        rule: "licenseref",
        severity: "review",
        file: decl.file,
        line: decl.line,
        excerpt: `declared license: ${decl.value}`,
        message: ruleById("licenseref")?.title ?? "LicenseRef",
      });
    } else if (decl.standard && textFindings.length > 0) {
      const first = textFindings[0] as Finding;
      findings.push({
        rule: "mismatch",
        severity: "review",
        file: decl.file,
        line: decl.line,
        excerpt: `declared ${decl.value} but ${first.file}:${first.line} restricts more`,
        message: ruleById("mismatch")?.title ?? "Mismatch",
      });
    }
  }

  // Missing license: per manifest directory, ancestor up to root
  // counts. No manifest and no license file at all is also UNKNOWN.
  const presenceDirs = new Set(walked.presenceFiles.map((rel) => dirname(rel)));
  const hasPresenceAtOrAbove = (dir: string): boolean => {
    let current = dir;
    for (;;) {
      if (presenceDirs.has(current)) return true;
      if (current === "." || current === "") return false;
      current = dirname(current);
    }
  };
  if (walked.manifests.length === 0 && walked.presenceFiles.length === 0) {
    findings.push({
      rule: "missing-license",
      severity: "review",
      file: ".",
      line: 1,
      excerpt: "no LICENSE, LICENCE, or COPYING file found",
      message: ruleById("missing-license")?.title ?? "Missing license",
    });
  }
  for (const rel of walked.manifests) {
    if (!hasPresenceAtOrAbove(dirname(rel))) {
      findings.push({
        rule: "missing-license",
        severity: "review",
        file: rel,
        line: 1,
        excerpt: "manifest without a license file in this directory or above",
        message: ruleById("missing-license")?.title ?? "Missing license",
      });
    }
  }

  findings.sort(
    (a, b) =>
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.rule.localeCompare(b.rule),
  );
  const policy = applyPolicy(root, findings, options);
  findings = policy.findings;

  const party = options.party ?? null;
  const partyExcluded = party
    ? findings.some(
        (finding) =>
          finding.rule === "excluded-party" &&
          (finding.party ?? finding.excerpt)
            .toLowerCase()
            .includes(party.toLowerCase()),
      )
    : false;

  return {
    root,
    verdict: verdictOf(findings),
    findings,
    allowed: policy.allowed,
    filesScanned: walked.licenseFiles.length + walked.manifests.length,
    licenseFiles: walked.licenseFiles,
    manifests: walked.manifests,
    declared,
    detected,
    party,
    partyExcluded,
  };
}

export interface DiffResult {
  added: Finding[];
  resolved: Finding[];
}

function findingKey(finding: Finding): string {
  return [finding.rule, finding.file, finding.line, finding.excerpt].join("|");
}

export function diffFindings(
  baseline: Finding[],
  current: Finding[],
): DiffResult {
  const baseKeys = new Set(baseline.map(findingKey));
  const currentKeys = new Set(current.map(findingKey));
  return {
    added: current.filter((finding) => !baseKeys.has(findingKey(finding))),
    resolved: baseline.filter(
      (finding) => !currentKeys.has(findingKey(finding)),
    ),
  };
}

export function initPolicy(dir: string): string {
  const path = join(dir, "clausegate.json");
  if (existsSync(path)) {
    throw new Error(`clausegate.json already exists in ${dir}`);
  }
  const scaffold = {
    allow: [
      {
        rule: "ai-training-ban",
        file: "LICENSE",
        owner: "replace-with-a-named-owner",
        expiry: "2027-01-01",
        rationale: "replace with why this finding is accepted, and until when",
      },
    ],
  };
  writeFileSync(path, JSON.stringify(scaffold, null, 2) + "\n");
  return path;
}
