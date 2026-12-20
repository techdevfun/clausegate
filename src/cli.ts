#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { VERSION } from "./rules.js";
import {
  diffFindings,
  exitCodeOf,
  initPolicy,
  isRealDate,
  scanTree,
  type Finding,
  type ScanOptions,
} from "./scan.js";
import {
  explainRule,
  renderJson,
  renderPlaybook,
  renderSarif,
  renderSummary,
  renderText,
  ruleList,
} from "./render.js";

const HELP = `clausegate ${VERSION} - catch bespoke license clauses SPDX ids hide

Usage:
  clausegate scan [path] [options]     Scan a directory tree (default)
  clausegate diff [path] --baseline <report.json>
                                       Exit 1 when new findings appear
  clausegate explain <rule>            Explain one rule
  clausegate playbook [path]           Scan and print fix steps per rule
  clausegate init [path]               Scaffold clausegate.json policy

Options:
  --json                  Print the report as JSON (redirect to save)
  --sarif <file>          Write a SARIF report for code scanning
  --summary <file>        Write a markdown summary (CI step summary)
  --fail-on <level>       excluded | review | never (default: review)
  --party <name>          Check whether a named party is excluded
  --policy <file>         Policy file (default: <path>/clausegate.json)
  --exclude <a,b>         Extra directory names to skip
  --include <a,b>         Scan default-skipped dirs (vendor,
                          node_modules, dist, .git) anyway
  --today <YYYY-MM-DD>    Pin the date for allowlist expiry checks
  --baseline <file>       Baseline JSON report for diff
  --help, --version

Verdicts and exit codes: CLEAR 0, EXCLUDED 1, REVIEW 2.
With --fail-on excluded, REVIEW exits 0. With --fail-on never, the
scan always exits 0 and only reports. Usage errors exit 2.

Rules:
${ruleList()}

Offline by design: no network calls, no credentials, local files only.
Not legal advice.
`;

interface Args {
  command: string;
  positional: string[];
  flags: Map<string, string | true>;
}

function parseArgs(argv: string[]): Args {
  const flags = new Map<string, string | true>();
  const positional: string[] = [];
  const valueFlags = new Set([
    "sarif",
    "summary",
    "fail-on",
    "party",
    "policy",
    "exclude",
    "include",
    "today",
    "baseline",
  ]);
  const booleanFlags = new Set(["json", "help", "version"]);
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] as string;
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const name = eq >= 0 ? arg.slice(2, eq) : arg.slice(2);
      const inlineValue = eq >= 0 ? arg.slice(eq + 1) : undefined;
      if (valueFlags.has(name)) {
        const value = inlineValue ?? argv[i + 1];
        if (!value || (inlineValue === undefined && value.startsWith("--"))) {
          throw new Error(`--${name} needs a value`);
        }
        flags.set(name, value);
        if (inlineValue === undefined) i += 1;
      } else if (booleanFlags.has(name)) {
        if (inlineValue !== undefined) {
          throw new Error(`--${name} takes no value`);
        }
        flags.set(name, true);
      } else {
        // A mistyped flag (for example --partyx) must fail loudly:
        // silently ignoring it would drop the party check.
        throw new Error(`unknown flag --${name} (see --help)`);
      }
    } else if (
      arg.startsWith("-") &&
      arg !== "-" &&
      arg !== "-h" &&
      arg !== "-v"
    ) {
      throw new Error(`unknown flag ${arg} (see --help)`);
    } else {
      positional.push(arg);
    }
  }
  const command = positional[0] ?? "scan";
  const known = ["scan", "diff", "explain", "playbook", "init"];
  if (known.includes(command)) {
    return { command, positional: positional.slice(1), flags };
  }
  // A bare path means scan that path.
  return { command: "scan", positional, flags };
}

function scanOptions(args: Args): ScanOptions {
  const options: ScanOptions = {};
  const party = args.flags.get("party");
  if (typeof party === "string") options.party = party;
  const policy = args.flags.get("policy");
  if (typeof policy === "string") options.policyPath = policy;
  const today = args.flags.get("today");
  if (typeof today === "string") options.today = today;
  const exclude = args.flags.get("exclude");
  if (typeof exclude === "string") {
    options.exclude = exclude
      .split(",")
      .map((part) => part.trim())
      .filter(Boolean);
  }
  const include = args.flags.get("include");
  if (typeof include === "string") {
    options.include = include
      .split(",")
      .map((part) => part.trim())
      .filter(Boolean);
  }
  return options;
}

function gateExit(verdict: string, failOn: string): number {
  if (failOn === "never") return 0;
  if (failOn === "excluded") return verdict === "EXCLUDED" ? 1 : 0;
  return exitCodeOf(verdict as "CLEAR" | "EXCLUDED" | "REVIEW");
}

function main(argv: string[]): number {
  let args: Args;
  try {
    args = parseArgs(argv);
  } catch (error) {
    console.error(`error: ${(error as Error).message}`);
    return 2;
  }
  if (args.flags.has("help") || argv.includes("-h")) {
    process.stdout.write(HELP);
    return 0;
  }
  if (args.flags.has("version") || argv.includes("-v")) {
    console.log(VERSION);
    return 0;
  }

  if (args.command === "explain") {
    const id = args.positional[0];
    if (!id) {
      console.error("error: explain needs a rule id\n" + ruleList());
      return 2;
    }
    const text = explainRule(id);
    if (!text) {
      console.error(`error: unknown rule "${id}"\n` + ruleList());
      return 2;
    }
    process.stdout.write(text);
    return 0;
  }

  if (args.command === "init") {
    const dir = args.positional[0] ?? ".";
    try {
      const path = initPolicy(dir);
      console.log(`wrote ${path}`);
      console.log("edit owner, expiry, and rationale before relying on it");
      return 0;
    } catch (error) {
      console.error(`error: ${(error as Error).message}`);
      return 2;
    }
  }

  if (args.positional.length > 1) {
    console.error(
      `error: unexpected extra argument "${args.positional[1]}" (see --help)`,
    );
    return 2;
  }
  const todayFlag = args.flags.get("today");
  if (typeof todayFlag === "string" && !isRealDate(todayFlag)) {
    console.error("error: --today must be a real date in YYYY-MM-DD form");
    return 2;
  }
  const root = args.positional[0] ?? ".";
  const failOn = args.flags.get("fail-on");
  const failOnValue = typeof failOn === "string" ? failOn : "review";
  if (!["excluded", "review", "never"].includes(failOnValue)) {
    console.error("error: --fail-on must be excluded, review, or never");
    return 2;
  }

  let result;
  try {
    result = scanTree(root, scanOptions(args));
  } catch (error) {
    console.error(`error: cannot scan ${root}: ${(error as Error).message}`);
    return 2;
  }

  if (args.command === "playbook") {
    process.stdout.write(renderPlaybook(result));
    return gateExit(result.verdict, failOnValue);
  }

  if (args.command === "diff") {
    const baselinePath = args.flags.get("baseline");
    if (typeof baselinePath !== "string") {
      console.error("error: diff needs --baseline <report.json>");
      return 2;
    }
    let baseline: Finding[];
    try {
      const parsed = JSON.parse(readFileSync(baselinePath, "utf8")) as {
        findings?: Finding[];
      };
      baseline = parsed.findings ?? [];
    } catch (error) {
      console.error(`error: cannot read baseline: ${(error as Error).message}`);
      return 2;
    }
    const diff = diffFindings(baseline, result.findings);
    console.log(
      `clausegate diff ${root} vs ${baselinePath}: ` +
        `${diff.added.length} new, ${diff.resolved.length} resolved`,
    );
    for (const finding of diff.added) {
      console.log(
        `[NEW] ${finding.rule} ${finding.file}:${finding.line} - ${finding.excerpt}`,
      );
    }
    for (const finding of diff.resolved) {
      console.log(`[RESOLVED] ${finding.rule} ${finding.file}:${finding.line}`);
    }
    console.log(`verdict: ${result.verdict}`);
    return diff.added.length > 0 ? 1 : 0;
  }

  const sarif = args.flags.get("sarif");
  if (typeof sarif === "string") writeFileSync(sarif, renderSarif(result));
  const summary = args.flags.get("summary");
  if (typeof summary === "string") {
    writeFileSync(summary, renderSummary(result));
  }
  if (args.flags.has("json")) {
    process.stdout.write(renderJson(result));
  } else {
    process.stdout.write(renderText(result));
  }
  return gateExit(result.verdict, failOnValue);
}

process.exitCode = main(process.argv.slice(2));
