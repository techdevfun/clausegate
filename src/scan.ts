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

function extractParty(line: string): string | undefined {
  const name = String.raw`"?([A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3})`;
  const patterns = [
    new RegExp(
      String.raw`(?:[Ee]xcluded|[Pp]rohibited|[Dd]enied) [Pp]art(?:y|ies)\s*(?:is|are|:|-)?\s*` +
        name,
    ),
    new RegExp(
      String.raw`(?:granted|licensed|apply|extend|available) to\s+` + name,
    ),
    new RegExp(String.raw`\bwith the exception of\s+` + name),
    new RegExp(String.raw`\bexcludes\s+` + name),
    new RegExp(String.raw`\bdoes not grant[^.]{0,60}\bto\s+` + name),
    new RegExp(String.raw`\bexcept (?:for )?` + name),
    // "<Party> and its affiliates are excluded from this grant."
    /^"?([A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*){0,3}?)(?: and (?:its|their) affiliates)?\s+(?:is|are) excluded from/i,
    // Lowercase party after a grant-to-everyone shape.
    /\bexcept (?:for )?([a-z][\w&.'-]*(?: [a-z][\w&.'-]*){0,3}?)(?:\.|,| and\b| or\b|$)/,
  ];
  for (const pattern of patterns) {
    const match = line.match(pattern);
    if (match?.[1]) {
      // A name token can swallow the sentence-ending period and
      // the next capitalized word ("Labs. This ..."); cut there.
      return (match[1].split(". ")[0] as string).replace(/[.,;:]$/, "");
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
        /(may not|must not|shall not|prohibit\w*|forbid\w*|not permitted|not allowed|not be used|no use\b|no [^.]{0,30}(training|distillation)|opts?[ -]?out|without (prior )?(written )?permission|excluded|banned)/i.test(
          scanned,
        );
      if (!prohibits) continue;
    }
    if (rule.patterns.some((re) => re.test(scanned))) matched.push(rule.id);
  }
  return matched;
}

/** Scan one license-like text. Exported for unit tests. */
export function scanLicenseText(file: string, text: string): Finding[] {
  const findings: Finding[] = [];
  const lines = text.split(/\r?\n/);
  const perLine = lines.map((line) => matchingRules(line));
  const push = (ruleId: string, index: number, excerpt: string): void => {
    const rule = RULES.find((candidate) => candidate.id === ruleId);
    if (!rule) return;
    const finding: Finding = {
      rule: rule.id,
      severity: rule.severity,
      file,
      line: index + 1,
      excerpt: excerptOf(excerpt),
      message: rule.title,
    };
    if (rule.id === "excluded-party") {
      const party = extractParty(excerpt);
      if (party) finding.party = party;
    }
    findings.push(finding);
  };
  lines.forEach((line, index) => {
    for (const ruleId of perLine[index] ?? []) push(ruleId, index, line);
  });
  // Wrapped clauses: a restriction split across lines matches no
  // single line alone. Check joined two- and three-line windows,
  // attributed to the first line, only when no line in the window
  // already matched that rule and no finding for it sits inside
  // the window (dedupe: one clause, one finding).
  for (const size of [2, 3]) {
    for (let index = 0; index + size - 1 < lines.length; index += 1) {
      const window = lines.slice(index, index + size);
      const joined = window
        .map((line, offset) => (offset === 0 ? line : line.trim()))
        .join(" ");
      for (const ruleId of matchingRules(joined)) {
        // One clause, one finding: a finding for the same rule on
        // or next to the window (per-line or a smaller window)
        // already reports this clause.
        const alreadyInWindow = findings.some(
          (finding) =>
            finding.rule === ruleId &&
            finding.line >= index &&
            finding.line <= index + size + 1,
        );
        const perLineHit = window.some((_, offset) =>
          (perLine[index + offset] ?? []).includes(ruleId),
        );
        if (!alreadyInWindow && !perLineHit) {
          push(ruleId, index, joined);
        }
      }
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
