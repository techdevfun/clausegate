import { RULES, VERSION, ruleById } from "./rules.js";
import { exitCodeOf, type Finding, type ScanResult } from "./scan.js";

export const LIMITS =
  "limits: pattern-based scan of local files only. Not legal advice. " +
  "A CLEAR verdict means no known bespoke clause matched, not that " +
  "counsel has approved the license.";

function findingLine(finding: Finding): string {
  const tag = finding.severity === "excluded" ? "EXCLUDED" : "REVIEW";
  const party = finding.party ? ` (party: ${finding.party})` : "";
  return `[${tag}] ${finding.rule} ${finding.file}:${finding.line}${party} - ${finding.message}`;
}

export function renderText(result: ScanResult): string {
  const lines: string[] = [];
  lines.push(`clausegate ${VERSION} - scan ${result.root}`);
  lines.push(
    `scanned ${result.filesScanned} file(s): ` +
      `${result.licenseFiles.length} license-like, ` +
      `${result.manifests.length} manifest(s)`,
  );
  for (const decl of result.declared) {
    lines.push(
      `declared: ${decl.value} (${decl.file}:${decl.line})` +
        (decl.standard ? "" : " [non-standard]"),
    );
  }
  for (const item of result.detected) {
    lines.push(`detected: ${item.kind} fingerprint in ${item.file}`);
  }
  if (result.party) {
    lines.push(
      result.partyExcluded
        ? `party check: "${result.party}" IS named as excluded`
        : `party check: "${result.party}" is not named as excluded`,
    );
  }
  for (const finding of result.findings) {
    lines.push(findingLine(finding));
    lines.push(`  > ${finding.excerpt}`);
  }
  for (const allowed of result.allowed) {
    lines.push(
      `[ALLOWED] ${allowed.rule} ${allowed.file}:${allowed.line} ` +
        `(owner ${allowed.owner}, expires ${allowed.expiry})`,
    );
    lines.push(`  rationale: ${allowed.rationale}`);
  }
  if (result.findings.length === 0) {
    lines.push("no bespoke exclusion or restriction clause matched");
  }
  lines.push(`verdict: ${result.verdict} (exit ${exitCodeOf(result.verdict)})`);
  lines.push(LIMITS);
  return lines.join("\n") + "\n";
}

export function renderJson(result: ScanResult): string {
  return (
    JSON.stringify(
      {
        tool: "clausegate",
        version: VERSION,
        root: result.root,
        verdict: result.verdict,
        exitCode: exitCodeOf(result.verdict),
        filesScanned: result.filesScanned,
        licenseFiles: result.licenseFiles,
        manifests: result.manifests,
        declared: result.declared,
        detected: result.detected,
        party: result.party,
        partyExcluded: result.partyExcluded,
        findings: result.findings,
        allowed: result.allowed,
        limits: LIMITS,
      },
      null,
      2,
    ) + "\n"
  );
}

export function renderSarif(result: ScanResult): string {
  const rules = RULES.map((rule) => ({
    id: rule.id,
    name: rule.id,
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.why },
    help: { text: rule.fix },
    defaultConfiguration: {
      level: rule.severity === "excluded" ? "error" : "warning",
    },
  }));
  const results = result.findings.map((finding) => ({
    ruleId: finding.rule,
    level: finding.severity === "excluded" ? "error" : "warning",
    message: { text: `${finding.message}: ${finding.excerpt}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: finding.file },
          region: {
            startLine: finding.line,
            snippet: { text: finding.excerpt },
          },
        },
      },
    ],
  }));
  return (
    JSON.stringify(
      {
        $schema: "https://json.schemastore.org/sarif-2.1.0.json",
        version: "2.1.0",
        runs: [
          {
            tool: {
              driver: {
                name: "clausegate",
                version: VERSION,
                informationUri: "https://github.com/techdevfun/clausegate",
                rules,
              },
            },
            results,
          },
        ],
      },
      null,
      2,
    ) + "\n"
  );
}

export function renderSummary(result: ScanResult): string {
  const lines: string[] = [];
  lines.push(`## clausegate: ${result.verdict}`);
  lines.push("");
  lines.push(
    `Scanned ${result.filesScanned} file(s) under \`${result.root}\`. ` +
      `Exit code ${exitCodeOf(result.verdict)}.`,
  );
  lines.push("");
  if (result.findings.length === 0) {
    lines.push("No bespoke exclusion or restriction clause matched.");
  } else {
    lines.push("| Severity | Rule | Location | Excerpt |");
    lines.push("|---|---|---|---|");
    for (const finding of result.findings) {
      const excerpt = finding.excerpt.replace(/\|/g, "\\|");
      lines.push(
        `| ${finding.severity} | ${finding.rule} | ` +
          `${finding.file}:${finding.line} | ${excerpt} |`,
      );
    }
  }
  if (result.allowed.length > 0) {
    lines.push("");
    lines.push("Allowed by policy (owner and expiry recorded):");
    for (const allowed of result.allowed) {
      lines.push(
        `- ${allowed.rule} ${allowed.file}:${allowed.line} ` +
          `(owner ${allowed.owner}, expires ${allowed.expiry}): ${allowed.rationale}`,
      );
    }
  }
  lines.push("");
  lines.push(`_${LIMITS}_`);
  return lines.join("\n") + "\n";
}

export function renderPlaybook(result: ScanResult): string {
  const lines: string[] = [];
  lines.push(`clausegate playbook - ${result.root}`);
  lines.push(`verdict: ${result.verdict} (exit ${exitCodeOf(result.verdict)})`);
  if (result.findings.length === 0) {
    lines.push("Nothing to fix. Keep the gate in CI so a future license");
    lines.push("change cannot slip in under the same SPDX identifier.");
  }
  const seen = new Set<string>();
  for (const finding of result.findings) {
    if (seen.has(finding.rule)) continue;
    seen.add(finding.rule);
    const rule = ruleById(finding.rule);
    if (!rule) continue;
    lines.push("");
    lines.push(`${rule.id} - ${rule.title}`);
    lines.push(`  why: ${rule.why}`);
    lines.push(`  fix: ${rule.fix}`);
  }
  lines.push("");
  lines.push(LIMITS);
  return lines.join("\n") + "\n";
}

export function explainRule(id: string): string | null {
  const rule = ruleById(id);
  if (!rule) return null;
  return (
    [
      `${rule.id} [${rule.severity}] - ${rule.title}`,
      "",
      `why: ${rule.why}`,
      "",
      `fix: ${rule.fix}`,
      "",
      LIMITS,
    ].join("\n") + "\n"
  );
}

export function ruleList(): string {
  return RULES.map((rule) => `  ${rule.id} [${rule.severity}]`).join("\n");
}
