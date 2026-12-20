import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const CLI = new URL("../dist/cli.js", import.meta.url).pathname;
const EXAMPLES = new URL("../examples", import.meta.url).pathname;

function run(args) {
  const result = spawnSync("node", [CLI, ...args], { encoding: "utf8" });
  return { code: result.status, out: result.stdout, err: result.stderr };
}

test("excluded-party example exits 1 with EXCLUDED verdict", () => {
  const { code, out } = run(["scan", join(EXAMPLES, "excluded-party")]);
  assert.equal(code, 1);
  assert.match(out, /verdict: EXCLUDED/);
  assert.match(out, /excluded-party LICENSE:\d+/);
  assert.match(out, /ai-training-ban/);
  assert.match(out, /mismatch/);
});

test("mismatch example exits 2 with REVIEW verdict", () => {
  const { code, out } = run(["scan", join(EXAMPLES, "mismatch")]);
  assert.equal(code, 2);
  assert.match(out, /verdict: REVIEW/);
  assert.match(out, /declared: MIT/);
});

test("clean example exits 0 with CLEAR verdict", () => {
  const { code, out } = run(["scan", join(EXAMPLES, "clean")]);
  assert.equal(code, 0);
  assert.match(out, /verdict: CLEAR/);
  assert.match(out, /detected: MIT fingerprint/);
});

test("--party names the excluded party and clears others", () => {
  const hit = run([
    "scan",
    join(EXAMPLES, "excluded-party"),
    "--party",
    "Northwind",
  ]);
  assert.match(hit.out, /IS named as excluded/);
  const miss = run([
    "scan",
    join(EXAMPLES, "excluded-party"),
    "--party",
    "Globex",
  ]);
  assert.match(miss.out, /is not named as excluded/);
});

test("--fail-on never reports but exits 0", () => {
  const { code, out } = run([
    "scan",
    join(EXAMPLES, "excluded-party"),
    "--fail-on",
    "never",
  ]);
  assert.equal(code, 0);
  assert.match(out, /verdict: EXCLUDED/);
});

test("--fail-on excluded lets REVIEW pass", () => {
  const { code } = run([
    "scan",
    join(EXAMPLES, "mismatch"),
    "--fail-on",
    "excluded",
  ]);
  assert.equal(code, 0);
});

test("--json prints a parseable report", () => {
  const { code, out } = run(["scan", join(EXAMPLES, "clean"), "--json"]);
  assert.equal(code, 0);
  const parsed = JSON.parse(out);
  assert.equal(parsed.tool, "clausegate");
  assert.equal(parsed.verdict, "CLEAR");
});

test("--sarif and --summary write files", () => {
  const dir = mkdtempSync(join(tmpdir(), "clausegate-e2e-"));
  const sarif = join(dir, "out.sarif");
  const summary = join(dir, "summary.md");
  const { code } = run([
    "scan",
    join(EXAMPLES, "mismatch"),
    "--sarif",
    sarif,
    "--summary",
    summary,
    "--fail-on",
    "never",
  ]);
  assert.equal(code, 0);
  assert.equal(JSON.parse(readFileSync(sarif, "utf8")).version, "2.1.0");
  assert.match(readFileSync(summary, "utf8"), /clausegate: REVIEW/);
});

test("diff exits 1 on a new finding and 0 when unchanged", () => {
  const dir = mkdtempSync(join(tmpdir(), "clausegate-diff-"));
  const baseline = join(dir, "baseline.json");
  const clean = run(["scan", join(EXAMPLES, "clean"), "--json"]);
  writeFileSync(baseline, clean.out);
  const same = run(["diff", join(EXAMPLES, "clean"), "--baseline", baseline]);
  assert.equal(same.code, 0);
  const worse = run([
    "diff",
    join(EXAMPLES, "excluded-party"),
    "--baseline",
    baseline,
  ]);
  assert.equal(worse.code, 1);
  assert.match(worse.out, /\[NEW\] excluded-party/);
});

test("explain prints rule guidance, unknown rule exits 2", () => {
  const ok = run(["explain", "excluded-party"]);
  assert.equal(ok.code, 0);
  assert.match(ok.out, /Not legal advice/);
  assert.equal(run(["explain", "nope"]).code, 2);
});

test("playbook prints fix steps for findings", () => {
  const { code, out } = run([
    "playbook",
    join(EXAMPLES, "mismatch"),
    "--fail-on",
    "never",
  ]);
  assert.equal(code, 0);
  assert.match(out, /mismatch -/);
  assert.match(out, /fix:/);
});

test("init scaffolds policy once and refuses overwrite", () => {
  const dir = mkdtempSync(join(tmpdir(), "clausegate-init-"));
  assert.equal(run(["init", dir]).code, 0);
  const policy = JSON.parse(readFileSync(join(dir, "clausegate.json"), "utf8"));
  assert.ok(Array.isArray(policy.allow));
  assert.equal(run(["init", dir]).code, 2);
});

test("bare path scans, --help and --version work", () => {
  assert.equal(run([join(EXAMPLES, "clean")]).code, 0);
  assert.match(run(["--help"]).out, /Verdicts and exit codes/);
  assert.match(run(["--version"]).out, /^\d+\.\d+\.\d+/);
});

test("invalid --fail-on is a usage error", () => {
  assert.equal(
    run(["scan", join(EXAMPLES, "clean"), "--fail-on", "sometimes"]).code,
    2,
  );
});

test("unknown flag is a usage error, not silently ignored", () => {
  const bad = run(["scan", join(EXAMPLES, "clean"), "--partyx", "Northwind"]);
  assert.equal(bad.code, 2);
  assert.match(bad.err, /unknown flag --partyx/);
  assert.equal(run(["scan", join(EXAMPLES, "clean"), "--nope"]).code, 2);
});

test("--include scans vendor, default skip stays CLEAR", () => {
  const dir = mkdtempSync(join(tmpdir(), "clausegate-include-"));
  writeFileSync(join(dir, "LICENSE"), "MIT License\n");
  const vendor = join(dir, "vendor", "dep");
  mkdirSync(vendor, { recursive: true });
  writeFileSync(join(vendor, "LICENSE"), "Excluded Party: Northwind.\n");
  assert.equal(run(["scan", dir]).code, 0);
  const included = run(["scan", dir, "--include", "vendor"]);
  assert.equal(included.code, 1);
  assert.match(included.out, /verdict: EXCLUDED/);
});

test("--flag=value form works and bad --today is a usage error", () => {
  const ok = run([
    "scan",
    join(EXAMPLES, "excluded-party"),
    "--party=Northwind",
  ]);
  assert.match(ok.out, /IS named as excluded/);
  assert.equal(
    run(["scan", join(EXAMPLES, "clean"), "--today", "9999-99-99"]).code,
    2,
  );
});
