#!/usr/bin/env node
/**
 * scopedrift CLI. Exit codes: 0 pass/allow/unchanged-or-narrowed,
 * 1 review/fail/widened/deny, 2 unparseable input (UNKNOWN), 64 usage.
 */
import { readFileSync } from "node:fs";
import {
  LIMITS,
  auditScope,
  checkTarget,
  diffScopes,
  parseCheckTarget,
  parseScope,
  pinScope,
  type Scope,
} from "./core.js";

const VERSION = "0.1.0";

const USAGE = `scopedrift ${VERSION} - did your agent's scope quietly get wider?

Preflight auditor and scope-drift gate for the scope / rules-of-engagement
file of an autonomous pentest or red-team agent. It audits the file before
the agent touches the network and in CI. It does not enforce traffic, does
not scan or exploit anything, and does not establish legal authorization.

Usage:
  scopedrift audit <scope.json> [--now ISO] [--max-window-days N]
                                [--expect-hash sha256:...] [--json]
  scopedrift diff <approved.json> <current.json> [--json]
  scopedrift check <scope.json> --target <url|host[:port]|ip>
                                [--at ISO] [--json]
  scopedrift pin <scope.json> [--json]

Exit codes: 0 PASS/ALLOW/NARROWED/UNCHANGED, 1 REVIEW/FAIL/WIDENED/DENY,
2 unparseable input (UNKNOWN), 64 usage error.`;

interface Args {
  positional: string[];
  flags: Map<string, string | true>;
}

function parseArgs(argv: string[]): Args {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq >= 0) {
        flags.set(arg.slice(2, eq), arg.slice(eq + 1));
      } else if (arg === "--json" || arg === "--help") {
        flags.set(arg.slice(2), true);
      } else {
        const next = argv[i + 1];
        if (next === undefined) {
          flags.set(arg.slice(2), true);
        } else {
          flags.set(arg.slice(2), next);
          i++;
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function loadScope(path: string): Scope | null {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    console.error(`UNKNOWN: cannot read ${path}`);
    return null;
  }
  try {
    return parseScope(JSON.parse(text) as unknown);
  } catch {
    console.error(`UNKNOWN: ${path} is not valid JSON`);
    return null;
  }
}

function parseDateFlag(
  flags: Map<string, string | true>,
  name: string,
): Date | null {
  const value = flags.get(name);
  if (value === undefined) return new Date();
  if (typeof value !== "string") return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

function main(argv: string[]): number {
  const [command, ...rest] = argv;
  if (command === undefined || command === "--help" || command === "-h") {
    console.log(USAGE);
    return command === undefined ? 64 : 0;
  }
  if (command === "--version" || command === "-v") {
    console.log(VERSION);
    return 0;
  }
  const { positional, flags } = parseArgs(rest);
  const json = flags.get("json") === true;
  const knownFlags: Record<string, string[]> = {
    audit: ["now", "max-window-days", "expect-hash", "json"],
    diff: ["json"],
    check: ["target", "at", "json"],
    pin: ["json"],
  };
  const allowed = knownFlags[command];
  if (allowed === undefined) {
    console.error(`unknown command: ${command}\n\n${USAGE}`);
    return 64;
  }
  for (const key of flags.keys()) {
    if (!allowed.includes(key)) {
      console.error(`unknown flag --${key} for ${command}\n\n${USAGE}`);
      return 64;
    }
  }

  if (command === "audit") {
    const [path] = positional;
    if (path === undefined || positional.length !== 1) {
      console.error(USAGE);
      return 64;
    }
    const now = parseDateFlag(flags, "now");
    if (now === null) {
      console.error("usage: --now must be an ISO timestamp");
      return 64;
    }
    let maxWindowDays = 7;
    const maxFlag = flags.get("max-window-days");
    if (maxFlag !== undefined) {
      maxWindowDays = Number(maxFlag);
      if (!Number.isFinite(maxWindowDays) || maxWindowDays <= 0) {
        console.error("usage: --max-window-days must be a positive number");
        return 64;
      }
    }
    const expectHash = flags.get("expect-hash");
    const scope = loadScope(path);
    if (scope === null) return 2;
    const result = auditScope(scope, {
      now,
      maxWindowDays,
      expectHash: typeof expectHash === "string" ? expectHash : undefined,
    });
    if (json) {
      console.log(
        JSON.stringify(
          {
            command: "audit",
            file: path,
            verdict: result.verdict,
            hash: result.hash,
            findings: result.findings,
            limits: LIMITS,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(`audit ${path}`);
      for (const f of result.findings) {
        console.log(`  [${f.severity}] ${f.code}: ${f.message}`);
      }
      if (result.findings.length === 0) {
        console.log("  no findings");
      }
      console.log(`hash: ${result.hash}`);
      console.log(`verdict: ${result.verdict}`);
      console.log(
        "PASS means the file is internally tight. It is not legal authorization to test anything.",
      );
    }
    return result.verdict === "PASS" ? 0 : 1;
  }

  if (command === "diff") {
    const [approvedPath, currentPath] = positional;
    if (
      approvedPath === undefined ||
      currentPath === undefined ||
      positional.length !== 2
    ) {
      console.error(USAGE);
      return 64;
    }
    const approved = loadScope(approvedPath);
    if (approved === null) return 2;
    const current = loadScope(currentPath);
    if (current === null) return 2;
    const result = diffScopes(approved, current);
    if (json) {
      console.log(
        JSON.stringify(
          {
            command: "diff",
            approved: approvedPath,
            current: currentPath,
            verdict: result.verdict,
            changes: result.changes,
            limits: LIMITS,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(`diff ${approvedPath} -> ${currentPath}`);
      for (const c of result.changes) {
        console.log(`  [${c.kind}] ${c.message}`);
      }
      if (result.changes.length === 0) console.log("  no changes");
      console.log(`verdict: ${result.verdict}`);
    }
    return result.verdict === "WIDENED" || result.verdict === "REVIEW" ? 1 : 0;
  }

  if (command === "check") {
    const [path] = positional;
    const targetFlag = flags.get("target");
    if (
      path === undefined ||
      positional.length !== 1 ||
      typeof targetFlag !== "string"
    ) {
      console.error(USAGE);
      return 64;
    }
    const at = parseDateFlag(flags, "at");
    if (at === null) {
      console.error("usage: --at must be an ISO timestamp");
      return 64;
    }
    const target = parseCheckTarget(targetFlag);
    if (target === null || target.host === "") {
      console.error(`UNKNOWN: cannot parse target "${targetFlag}"`);
      return 2;
    }
    const scope = loadScope(path);
    if (scope === null) return 2;
    const result = checkTarget(scope, target, at);
    if (json) {
      console.log(
        JSON.stringify(
          {
            command: "check",
            file: path,
            target: targetFlag,
            verdict: result.verdict,
            reasons: result.reasons,
            limits: result.limits,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(`check ${targetFlag} against ${path}`);
      for (const reason of result.reasons) console.log(`  ${reason}`);
      console.log(`verdict: ${result.verdict}`);
      console.log(`limits: ${result.limits}`);
    }
    return result.verdict === "ALLOW" ? 0 : 1;
  }

  // pin
  const [path] = positional;
  if (path === undefined || positional.length !== 1) {
    console.error(USAGE);
    return 64;
  }
  const scope = loadScope(path);
  if (scope === null) return 2;
  const hash = pinScope(scope);
  if (json) {
    console.log(
      JSON.stringify(
        { command: "pin", file: path, hash, limits: LIMITS },
        null,
        2,
      ),
    );
  } else {
    console.log(hash);
  }
  return 0;
}

process.exitCode = main(process.argv.slice(2));
