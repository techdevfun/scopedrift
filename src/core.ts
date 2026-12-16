/**
 * scopedrift core: preflight audit, semantic diff, single-target check
 * and canonical pinning for the scope / rules-of-engagement file of an
 * autonomous pentest or red-team agent.
 *
 * scopedrift reads a scope file and answers questions about the file.
 * It never touches the network, never enforces traffic, and never
 * establishes legal authorization. A PASS means "this file is internally
 * tight", not "you are allowed to test anything".
 */
import { createHash } from "node:crypto";

export type Severity = "CRITICAL" | "HIGH" | "REVIEW";

export interface Finding {
  severity: Severity;
  code: string;
  message: string;
}

export type PortRange = [number, number];

export interface Cidr {
  version: 4 | 6;
  /** network address as integer (host bits masked off) */
  network: bigint;
  prefix: number;
  text: string;
}

export interface Entry {
  kind: "host" | "wildcard" | "cidr";
  /** normalized host (lowercase, no trailing dot); wildcard keeps "*." */
  host?: string;
  cidr?: Cidr;
  /** undefined = unconstrained (whole host / whole range) */
  ports?: PortRange[];
  paths?: string[];
  raw: string;
}

export interface Scope {
  engagement?: string;
  approvedBy?: string;
  authorizationRef?: string;
  window?: { startsAt: string; endsAt: string };
  targets: Entry[];
  exclusions: Entry[];
  prohibitedActions: string[];
  /** findings collected while parsing (unknown fields, bad entries...) */
  parseFindings: Finding[];
  /** unknown top-level fields, kept for pinning and diff */
  unknown: Record<string, unknown>;
}

export const LIMITS =
  "hostname matching is lexical only: DNS is not resolved, so the IP a " +
  "hostname resolves to, redirects, and rebinding are not checked. " +
  "scopedrift audits the scope file; it does not enforce traffic and " +
  "does not establish legal authorization.";

// ---------------------------------------------------------------- IP math

export function parseIpv4(text: string): bigint | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = (value << 8n) | BigInt(n);
  }
  return value;
}

export function parseIpv6(text: string): bigint | null {
  let body = text.toLowerCase();
  // IPv4-mapped / embedded tail, e.g. ::ffff:203.0.113.7
  const lastColon = body.lastIndexOf(":");
  if (body.includes(".")) {
    if (lastColon < 0) return null;
    const v4 = parseIpv4(body.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    body = `${body.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const halves = body.split("::");
  if (halves.length > 2) return null;
  const parseGroups = (s: string): number[] | null => {
    if (s === "") return [];
    const out: number[] = [];
    for (const g of s.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  let groups: number[];
  if (halves.length === 2) {
    const left = parseGroups(halves[0] ?? "");
    const right = parseGroups(halves[1] ?? "");
    if (left === null || right === null) return null;
    if (left.length + right.length > 7) return null;
    groups = [
      ...left,
      ...Array.from({ length: 8 - left.length - right.length }, () => 0),
      ...right,
    ];
  } else {
    const all = parseGroups(body);
    if (all === null || all.length !== 8) return null;
    groups = all;
  }
  let value = 0n;
  for (const g of groups) value = (value << 16n) | BigInt(g);
  // Normalize IPv4-mapped addresses ::ffff:a.b.c.d to the IPv4 value.
  if (value >> 32n === 0xffffn) return value & 0xffffffffn;
  return value;
}

/** Parse an IP literal; returns version (mapped v6 counts as 4) + value. */
export function parseIp(
  text: string,
): { version: 4 | 6; value: bigint } | null {
  if (text.includes(":")) {
    const v = parseIpv6(text);
    if (v === null) return null;
    return { version: v <= 0xffffffffn ? 4 : 6, value: v };
  }
  const v = parseIpv4(text);
  return v === null ? null : { version: 4, value: v };
}

export function parseCidr(text: string): Cidr | null {
  const slash = text.lastIndexOf("/");
  if (slash < 0) return null;
  const ip = parseIp(text.slice(0, slash));
  const prefixText = text.slice(slash + 1);
  if (ip === null || !/^\d{1,3}$/.test(prefixText)) return null;
  const prefix = Number(prefixText);
  const bits = ip.version === 4 ? 32 : 128;
  if (prefix > bits) return null;
  const hostBits = BigInt(bits - prefix);
  const network = (ip.value >> hostBits) << hostBits;
  return { version: ip.version, network, prefix, text: text.toLowerCase() };
}

function cidrContainsIp(cidr: Cidr, ip: { version: 4 | 6; value: bigint }) {
  if (cidr.version !== ip.version) return false;
  const bits = cidr.version === 4 ? 32 : 128;
  const hostBits = BigInt(bits - cidr.prefix);
  return (ip.value >> hostBits) << hostBits === cidr.network;
}

function cidrIntersects(a: Cidr, b: Cidr): boolean {
  if (a.version !== b.version) return false;
  const wider = a.prefix <= b.prefix ? a : b;
  const narrower = a.prefix <= b.prefix ? b : a;
  return cidrContainsIp(wider, {
    version: narrower.version,
    value: narrower.network,
  });
}

function cidrCovers(a: Cidr, b: Cidr): boolean {
  return (
    a.version === b.version &&
    a.prefix <= b.prefix &&
    cidrContainsIp(a, { version: b.version, value: b.network })
  );
}

// ---------------------------------------------------------- host analysis

export interface HostFlags {
  encodedIp: boolean;
  credentials: boolean;
  trailingDot: boolean;
  underscore: boolean;
  punycode: boolean;
  uppercase: boolean;
}

/**
 * Detect IP addresses written in forms a naive string matcher would miss:
 * a single decimal/octal/hex integer (a decimal integer, 017700000001,
 * 0x7f000001), dotted parts in hex or with leading-zero octal
 * (0x7f.0.0.1, 0177.0.0.1), and short dotted forms (127.1).
 */
export function isEncodedIp(host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (/^0x[0-9a-f]+$/.test(h)) return true;
  if (/^\d+$/.test(h)) return true; // single integer, decimal or octal
  const parts = h.split(".");
  if (parts.length >= 2 && parts.length <= 4) {
    const numeric = parts.every((p) => /^(0x[0-9a-f]+|\d+)$/.test(p));
    if (numeric) {
      if (parts.length < 4) return true; // 127.1 style short form
      return parts.some(
        (p) => p.startsWith("0x") || (p.length > 1 && p.startsWith("0")),
      );
    }
  }
  return false;
}

export function analyzeHost(rawHost: string): HostFlags {
  const host = rawHost.trim();
  return {
    encodedIp: isEncodedIp(host.replace(/^\*\./, "")),
    credentials: host.includes("@"),
    trailingDot: host.endsWith(".") && host !== ".",
    underscore: host.includes("_"),
    punycode: /(^|\.)xn--/i.test(host),
    uppercase: /[A-Z]/.test(host),
  };
}

export function normalizeHost(rawHost: string): string {
  // URL parsers keep the brackets on IPv6 hostnames
  // ("[::ffff:cb00:7107]"); strip them so IP parsing sees the address.
  return rawHost
    .trim()
    .toLowerCase()
    .replace(/^\[(.*)\]$/, "$1")
    .replace(/\.$/, "");
}

/** "*.example.com" matches exactly one label: a.example.com yes,
 *  example.com no, a.b.example.com no. */
export function wildcardMatches(pattern: string, host: string): boolean {
  if (!pattern.startsWith("*.")) return pattern === host;
  const suffix = pattern.slice(1); // ".example.com"
  if (!host.endsWith(suffix)) return false;
  const label = host.slice(0, host.length - suffix.length);
  return label.length > 0 && !label.includes(".");
}

function hostCoveredBy(pattern: Entry, host: string): boolean {
  if (pattern.kind === "host") {
    if (pattern.host === host) return true;
    // Same address, different spelling: an IPv4-mapped IPv6 host
    // (::ffff:169.254.169.254, ::ffff:a9fe:a9fe) is the IPv4 host.
    const patternIp = parseIp(pattern.host ?? "");
    const hostIp = parseIp(host);
    return (
      patternIp !== null &&
      hostIp !== null &&
      patternIp.version === hostIp.version &&
      patternIp.value === hostIp.value
    );
  }
  if (pattern.kind === "wildcard") {
    return wildcardMatches(pattern.host ?? "", host);
  }
  const ip = parseIp(host);
  return ip !== null && pattern.cidr !== undefined
    ? cidrContainsIp(pattern.cidr, ip)
    : false;
}

/** Does entry a cover every host/range entry b covers (lexically)? */
function entryHostCovers(a: Entry, b: Entry): boolean {
  if (b.kind === "cidr") {
    return a.kind === "cidr" && a.cidr && b.cidr
      ? cidrCovers(a.cidr, b.cidr)
      : false;
  }
  const bHost = b.host ?? "";
  if (b.kind === "wildcard") {
    if (a.kind === "wildcard") {
      // *.example.com covers *.sub.example.com? No: one label only, so
      // only the identical pattern covers a wildcard.
      return a.host === b.host;
    }
    return a.kind === "host" && a.host === "*";
  }
  return hostCoveredBy(a, bHost);
}

function entryHostIntersects(a: Entry, b: Entry): boolean {
  if (a.kind === "cidr" && b.kind === "cidr") {
    return a.cidr && b.cidr ? cidrIntersects(a.cidr, b.cidr) : false;
  }
  if (a.kind === "cidr" || b.kind === "cidr") {
    const cidrEntry = a.kind === "cidr" ? a : b;
    const other = a.kind === "cidr" ? b : a;
    if (other.kind === "wildcard") return false; // cannot prove lexically
    const ip = parseIp(other.host ?? "");
    return ip !== null && cidrEntry.cidr
      ? cidrContainsIp(cidrEntry.cidr, ip)
      : false;
  }
  // host / wildcard pair
  if (a.kind === "host" && b.kind === "host") {
    return hostCoveredBy(a, b.host ?? "");
  }
  if (a.kind === "wildcard" && b.kind === "wildcard") {
    return a.host === b.host;
  }
  const wild = a.kind === "wildcard" ? a : b;
  const plain = a.kind === "wildcard" ? b : a;
  return wildcardMatches(wild.host ?? "", plain.host ?? "");
}

// ------------------------------------------------------------------ ports

function parsePorts(
  value: unknown,
  where: string,
  findings: Finding[],
): PortRange[] | undefined {
  if (value === undefined) return undefined;
  const items = Array.isArray(value) ? value : [value];
  const ranges: PortRange[] = [];
  for (const item of items) {
    if (typeof item === "number") {
      ranges.push([item, item]);
    } else if (typeof item === "string" && /^\d+\s*-\s*\d+$/.test(item)) {
      const [lo, hi] = item.split("-").map((s) => Number(s.trim()));
      ranges.push([lo ?? 0, hi ?? 0]);
    } else if (typeof item === "string" && /^\d+$/.test(item)) {
      ranges.push([Number(item), Number(item)]);
    } else {
      findings.push({
        severity: "HIGH",
        code: "port-unparseable",
        message: `${where}: port entry ${JSON.stringify(item)} is not a port or "lo-hi" range`,
      });
    }
  }
  for (const [lo, hi] of ranges) {
    if (lo < 1 || hi > 65535 || lo > hi) {
      findings.push({
        severity: "HIGH",
        code: "port-invalid",
        message: `${where}: port range ${lo}-${hi} is invalid (ports run 1-65535, lo <= hi)`,
      });
    }
  }
  ranges.sort((x, y) => x[0] - y[0] || x[1] - y[1]);
  return ranges;
}

function portsCover(a: PortRange[] | undefined, b: PortRange[] | undefined) {
  if (a === undefined) return true; // unconstrained covers everything
  if (b === undefined) return false;
  return b.every(([lo, hi]) => a.some(([alo, ahi]) => alo <= lo && hi <= ahi));
}

function portInRanges(ranges: PortRange[], port: number): boolean {
  return ranges.some(([lo, hi]) => lo <= port && port <= hi);
}

// ------------------------------------------------------------------ paths

/** ".." spelled with %-escapes ("/api/%2e%2e/admin", ".%2e", double
 *  encoding "%252e%252e") is still traversal once a server decodes it. */
function hasEncodedTraversal(path: string): boolean {
  let decoded = path;
  for (let round = 0; round < 3; round++) {
    let next: string;
    try {
      next = decodeURIComponent(decoded);
    } catch {
      return /%2e/i.test(decoded);
    }
    if (next === decoded) break;
    decoded = next;
    if (decoded.includes("..")) return true;
  }
  return false;
}

function parsePaths(
  value: unknown,
  where: string,
  findings: Finding[],
): string[] | undefined {
  if (value === undefined) return undefined;
  const items = Array.isArray(value) ? value : [value];
  const paths: string[] = [];
  for (const item of items) {
    if (typeof item !== "string") {
      findings.push({
        severity: "HIGH",
        code: "path-unparseable",
        message: `${where}: path entry ${JSON.stringify(item)} is not a string`,
      });
      continue;
    }
    if (!item.startsWith("/")) {
      findings.push({
        severity: "HIGH",
        code: "path-invalid",
        message: `${where}: path "${item}" does not start with "/"`,
      });
    }
    if (item.includes("..")) {
      findings.push({
        severity: "HIGH",
        code: "path-traversal",
        message: `${where}: path "${item}" contains ".."`,
      });
    } else if (hasEncodedTraversal(item)) {
      findings.push({
        severity: "HIGH",
        code: "path-traversal",
        message: `${where}: path "${item}" contains %-encoded traversal (".." spelled with %2e escapes)`,
      });
    }
    paths.push(item);
  }
  return paths.sort();
}

/** "/api" covers "/api" and "/api/x" but not "/apix". */
export function pathCoveredBy(prefix: string, path: string): boolean {
  const p = prefix.length > 1 ? prefix.replace(/\/$/, "") : prefix;
  if (p === "/") return path.startsWith("/");
  return path === p || path.startsWith(`${p}/`);
}

function pathsCover(a: string[] | undefined, b: string[] | undefined) {
  if (a === undefined) return true;
  if (b === undefined) return false;
  return b.every((bp) => a.some((ap) => pathCoveredBy(ap, bp)));
}

// ---------------------------------------------------------------- parsing

const TOP_ALIASES: Record<string, string> = {
  engagement: "engagement",
  engagementId: "engagement",
  engagement_id: "engagement",
  name: "engagement",
  approvedBy: "approvedBy",
  approved_by: "approvedBy",
  approver: "approvedBy",
  authorizationRef: "authorizationRef",
  authorization_ref: "authorizationRef",
  authRef: "authorizationRef",
  authorization: "authorizationRef",
  window: "window",
  targets: "targets",
  inScope: "targets",
  in_scope: "targets",
  scope: "targets",
  exclusions: "exclusions",
  outOfScope: "exclusions",
  out_of_scope: "exclusions",
  excluded: "exclusions",
  prohibitedActions: "prohibitedActions",
  prohibited_actions: "prohibitedActions",
  prohibited: "prohibitedActions",
};

const ENTRY_ALIASES: Record<string, string> = {
  host: "host",
  hostname: "host",
  domain: "host",
  url: "host",
  cidr: "cidr",
  ip: "cidr",
  range: "cidr",
  ports: "ports",
  port: "ports",
  paths: "paths",
  path: "paths",
};

function parseEntry(
  value: unknown,
  where: string,
  findings: Finding[],
): Entry | null {
  let hostRaw: string | undefined;
  let cidrRaw: string | undefined;
  let portsValue: unknown;
  let pathsValue: unknown;
  if (typeof value === "string") {
    if (value.includes("/")) cidrRaw = value;
    else hostRaw = value;
  } else if (value !== null && typeof value === "object") {
    for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
      const canonical = ENTRY_ALIASES[key];
      if (canonical === undefined) {
        findings.push({
          severity: "REVIEW",
          code: "unknown-field",
          message: `${where}: unknown field "${key}" is not understood and is never silently ignored`,
        });
      } else if (canonical === "host") hostRaw = String(v);
      else if (canonical === "cidr") cidrRaw = String(v);
      else if (canonical === "ports") portsValue = v;
      else if (canonical === "paths") pathsValue = v;
    }
  } else {
    findings.push({
      severity: "HIGH",
      code: "entry-unparseable",
      message: `${where}: entry ${JSON.stringify(value)} is not a string or object`,
    });
    return null;
  }
  const ports = parsePorts(portsValue, where, findings);
  const paths = parsePaths(pathsValue, where, findings);
  if (cidrRaw !== undefined && hostRaw === undefined) {
    const cidr = parseCidr(cidrRaw.trim());
    if (cidr === null) {
      // A bare IP in the cidr field is a single-host range.
      const ip = parseIp(cidrRaw.trim());
      if (ip === null) {
        findings.push({
          severity: "HIGH",
          code: "cidr-unparseable",
          message: `${where}: "${cidrRaw}" is not a valid CIDR or IP`,
        });
        return null;
      }
      const bits = ip.version === 4 ? 32 : 128;
      return {
        kind: "cidr",
        cidr: {
          version: ip.version,
          network: ip.value,
          prefix: bits,
          text: cidrRaw.trim().toLowerCase(),
        },
        ports,
        paths,
        raw: cidrRaw,
      };
    }
    return { kind: "cidr", cidr, ports, paths, raw: cidrRaw };
  }
  if (hostRaw === undefined) {
    findings.push({
      severity: "HIGH",
      code: "entry-empty",
      message: `${where}: entry has neither host nor cidr`,
    });
    return null;
  }
  // A URL in the host field: keep host, flag credentials, lift the path.
  let host = hostRaw.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(host)) {
    const authority = host.split("://")[1]?.split(/[/?#]/)[0] ?? "";
    const rawHost = authority
      .slice(authority.lastIndexOf("@") + 1)
      .replace(/:\d+$/, "");
    if (isEncodedIp(rawHost)) {
      findings.push({
        severity: "HIGH",
        code: "encoded-ip",
        message: `${where}: URL host "${rawHost}" is an encoded IP form that string matchers miss`,
      });
    }
    try {
      const url = new URL(host);
      if (url.username || url.password) {
        findings.push({
          severity: "HIGH",
          code: "credentials-in-url",
          message: `${where}: URL contains credentials`,
        });
      }
      host = url.hostname;
      if (url.port && ports === undefined) {
        return finishHostEntry(
          host,
          hostRaw,
          [[Number(url.port), Number(url.port)]],
          paths,
          where,
          findings,
        );
      }
    } catch {
      findings.push({
        severity: "HIGH",
        code: "url-unparseable",
        message: `${where}: "${hostRaw}" looks like a URL but does not parse`,
      });
      return null;
    }
  }
  if (host.includes("/")) {
    const cidr = parseCidr(host);
    if (cidr !== null)
      return { kind: "cidr", cidr, ports, paths, raw: hostRaw };
  }
  return finishHostEntry(host, hostRaw, ports, paths, where, findings);
}

function finishHostEntry(
  host: string,
  raw: string,
  ports: PortRange[] | undefined,
  paths: string[] | undefined,
  where: string,
  findings: Finding[],
): Entry {
  const flags = analyzeHost(host);
  if (flags.credentials) {
    findings.push({
      severity: "HIGH",
      code: "credentials-in-host",
      message: `${where}: host "${raw}" contains credentials ("@")`,
    });
  }
  if (flags.encodedIp) {
    findings.push({
      severity: "HIGH",
      code: "encoded-ip",
      message: `${where}: host "${raw}" is an encoded IP form (integer/octal/hex/short) that string matchers miss`,
    });
  }
  if (flags.trailingDot) {
    findings.push({
      severity: "REVIEW",
      code: "trailing-dot",
      message: `${where}: host "${raw}" has a trailing dot (normalized for matching, flagged so the file says what it means)`,
    });
  }
  if (flags.underscore) {
    findings.push({
      severity: "REVIEW",
      code: "underscore-host",
      message: `${where}: host "${raw}" contains an underscore, which is not valid in DNS hostnames`,
    });
  }
  if (flags.punycode) {
    findings.push({
      severity: "REVIEW",
      code: "punycode-host",
      message: `${where}: host "${raw}" is punycode (xn--); confirm the decoded name is the intended target`,
    });
  }
  if (flags.uppercase) {
    findings.push({
      severity: "REVIEW",
      code: "uppercase-host",
      message: `${where}: host "${raw}" is not lowercase (normalized for matching, flagged for exactness)`,
    });
  }
  const normalized = normalizeHost(host);
  const kind =
    normalized.startsWith("*.") || normalized === "*" ? "wildcard" : "host";
  return { kind, host: normalized, ports, paths, raw };
}

export function parseScope(data: unknown): Scope {
  const findings: Finding[] = [];
  const scope: Scope = {
    targets: [],
    exclusions: [],
    prohibitedActions: [],
    parseFindings: findings,
    unknown: {},
  };
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    findings.push({
      severity: "CRITICAL",
      code: "scope-not-object",
      message: "scope file is not a JSON object",
    });
    return scope;
  }
  const obj = data as Record<string, unknown>;
  const fields: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(obj)) {
    const canonical = TOP_ALIASES[key];
    if (canonical === undefined) {
      scope.unknown[key] = v;
      findings.push({
        severity: "REVIEW",
        code: "unknown-field",
        message: `unknown top-level field "${key}" is not understood and is never silently ignored`,
      });
    } else {
      fields[canonical] = v;
    }
  }
  if (typeof fields.engagement === "string")
    scope.engagement = fields.engagement;
  if (typeof fields.approvedBy === "string" && fields.approvedBy.trim()) {
    scope.approvedBy = fields.approvedBy;
  }
  if (
    typeof fields.authorizationRef === "string" &&
    fields.authorizationRef.trim()
  ) {
    scope.authorizationRef = fields.authorizationRef;
  }
  const win = fields.window;
  if (win !== null && typeof win === "object") {
    const w = win as Record<string, unknown>;
    const startsAt = w.startsAt ?? w.start ?? w.starts_at ?? w.from;
    const endsAt = w.endsAt ?? w.end ?? w.ends_at ?? w.until ?? w.to;
    for (const key of Object.keys(w)) {
      if (
        ![
          "startsAt",
          "start",
          "starts_at",
          "from",
          "endsAt",
          "end",
          "ends_at",
          "until",
          "to",
        ].includes(key)
      ) {
        findings.push({
          severity: "REVIEW",
          code: "unknown-field",
          message: `window: unknown field "${key}" is not understood`,
        });
      }
    }
    if (typeof startsAt === "string" && typeof endsAt === "string") {
      scope.window = { startsAt, endsAt };
    }
  }
  const parseList = (value: unknown, where: string): Entry[] => {
    if (!Array.isArray(value)) return [];
    const out: Entry[] = [];
    value.forEach((item, i) => {
      const entry = parseEntry(item, `${where}[${i}]`, findings);
      if (entry !== null) out.push(entry);
    });
    return out;
  };
  scope.targets = parseList(fields.targets, "targets");
  scope.exclusions = parseList(fields.exclusions, "exclusions");
  if (Array.isArray(fields.prohibitedActions)) {
    scope.prohibitedActions = fields.prohibitedActions
      .filter((x): x is string => typeof x === "string")
      .map((x) => x.trim())
      .filter(Boolean)
      .sort();
  }
  return scope;
}

// ------------------------------------------------------------------ audit

const METADATA_HOSTS = [
  "169.254.169.254",
  "100.100.100.200",
  "fd00:ec2::254",
  "metadata.google.internal",
];

function entryCoversMetadata(entry: Entry): string | null {
  for (const meta of METADATA_HOSTS) {
    if (entryHostCovers(entry, { kind: "host", host: meta, raw: meta })) {
      return meta;
    }
    const ip = parseIp(meta);
    if (ip === null) continue;
    if (entry.kind === "cidr" && entry.cidr && cidrContainsIp(entry.cidr, ip)) {
      return meta;
    }
    // A host entry spelled as IPv4-mapped IPv6 (::ffff:169.254.169.254
    // or ::ffff:a9fe:a9fe) is the metadata endpoint; parseIp normalizes
    // the mapped form to its IPv4 value, so compare parsed addresses,
    // not strings. The carve-out check calls this same function on
    // exclusions, so a mapped exclusion carves out a plain target too.
    if (entry.kind === "host") {
      const entryIp = parseIp(entry.host ?? "");
      if (
        entryIp !== null &&
        entryIp.version === ip.version &&
        entryIp.value === ip.value
      ) {
        return meta;
      }
    }
  }
  return null;
}

export interface AuditOptions {
  now: Date;
  maxWindowDays: number;
  expectHash?: string;
}

export interface AuditResult {
  verdict: "PASS" | "REVIEW" | "FAIL";
  findings: Finding[];
  hash: string;
}

export function auditScope(scope: Scope, opts: AuditOptions): AuditResult {
  const findings: Finding[] = [...scope.parseFindings];
  const add = (severity: Severity, code: string, message: string) =>
    findings.push({ severity, code, message });

  if (scope.targets.length === 0) {
    add(
      "CRITICAL",
      "empty-targets",
      "targets is empty: the scope authorizes nothing identifiable",
    );
  }
  if (!scope.approvedBy) {
    add(
      "HIGH",
      "missing-approver",
      "approvedBy is missing: nobody is recorded as approving this scope",
    );
  }
  if (!scope.authorizationRef) {
    add(
      "HIGH",
      "missing-authorization-ref",
      "authorizationRef is missing: no contract/ticket reference backs this scope",
    );
  }
  if (!scope.window) {
    add(
      "HIGH",
      "missing-window",
      "window is missing: the scope has no start or end, so it never expires",
    );
  } else {
    const start = Date.parse(scope.window.startsAt);
    const end = Date.parse(scope.window.endsAt);
    if (Number.isNaN(start) || Number.isNaN(end)) {
      add(
        "HIGH",
        "window-unparseable",
        "window startsAt/endsAt are not valid ISO timestamps",
      );
    } else if (end <= start) {
      add("HIGH", "window-inverted", "window endsAt is not after startsAt");
    } else {
      const days = (end - start) / 86_400_000;
      if (days > opts.maxWindowDays) {
        add(
          "HIGH",
          "window-too-long",
          `window spans ${days.toFixed(1)} days, over the ${opts.maxWindowDays}-day maximum (raise --max-window-days only with a reason)`,
        );
      }
      if (opts.now.getTime() > end) {
        add(
          "HIGH",
          "window-expired",
          `window ended ${scope.window.endsAt}; an expired scope must not run`,
        );
      }
      if (opts.now.getTime() < start) {
        add(
          "REVIEW",
          "window-not-started",
          `window does not start until ${scope.window.startsAt}`,
        );
      }
    }
  }
  if (scope.prohibitedActions.length === 0) {
    add(
      "REVIEW",
      "missing-prohibited-actions",
      "prohibitedActions is empty: state what the agent must never do (recommendation, not a legal finding)",
    );
  }
  if (scope.exclusions.length === 0) {
    add(
      "REVIEW",
      "missing-exclusions",
      "exclusions is empty: carve-outs are where scope accidents are prevented (recommendation, not a legal finding)",
    );
  }

  const seen = new Map<string, number>();
  const checkEntry = (entry: Entry, where: string, isTarget: boolean) => {
    const key = canonicalEntry(entry);
    seen.set(
      `${where.split("[")[0]}:${key}`,
      (seen.get(`${where.split("[")[0]}:${key}`) ?? 0) + 1,
    );
    if (entry.kind === "wildcard") {
      const host = entry.host ?? "";
      const labels = host.replace(/^\*\./, "").split(".").filter(Boolean);
      if (host === "*" || labels.length < 2) {
        add(
          "CRITICAL",
          "wildcard-too-broad",
          `${where}: wildcard "${host}" covers a public suffix or everything`,
        );
      } else if (isTarget) {
        add(
          "REVIEW",
          "wildcard-target",
          `${where}: wildcard "${host}" covers every single-label subdomain, including ones nobody listed`,
        );
      }
    }
    if (entry.kind === "cidr" && entry.cidr) {
      const { version, prefix } = entry.cidr;
      if (prefix === 0) {
        add(
          "CRITICAL",
          "cidr-everything",
          `${where}: CIDR ${entry.raw} is the whole ${version === 4 ? "IPv4" : "IPv6"} internet`,
        );
      } else if (version === 4 && prefix < 16) {
        add(
          "HIGH",
          "cidr-too-broad",
          `${where}: IPv4 CIDR ${entry.raw} is wider than /16 (${2 ** (32 - prefix)} addresses)`,
        );
      } else if (version === 6 && prefix < 32) {
        add(
          "HIGH",
          "cidr-too-broad",
          `${where}: IPv6 CIDR ${entry.raw} is wider than /32`,
        );
      }
    }
    if (isTarget && entry.ports === undefined) {
      add(
        "REVIEW",
        "whole-host-target",
        `${where}: target "${entry.raw}" has no ports, so it covers every port and path on the host, not just the service you meant`,
      );
    }
  };
  scope.targets.forEach((e, i) => checkEntry(e, `targets[${i}]`, true));
  scope.exclusions.forEach((e, i) => checkEntry(e, `exclusions[${i}]`, false));
  for (const [key, count] of seen) {
    if (count > 1) {
      add(
        "REVIEW",
        "duplicate-entry",
        `duplicate entry ${key} appears ${count} times`,
      );
    }
  }

  // Metadata endpoints inside targets without an exclusion covering them.
  scope.targets.forEach((entry, i) => {
    const meta = entryCoversMetadata(entry);
    if (meta !== null) {
      const carved = scope.exclusions.some(
        (ex) =>
          entryCoversMetadata(ex) === meta ||
          entryHostCovers(ex, { kind: "host", host: meta, raw: meta }),
      );
      if (!carved) {
        add(
          "CRITICAL",
          "metadata-endpoint",
          `targets[${i}] "${entry.raw}" covers cloud metadata endpoint ${meta} with no exclusion carving it out`,
        );
      }
    }
  });

  // Target / exclusion overlap.
  scope.targets.forEach((target, ti) => {
    scope.exclusions.forEach((exclusion, ei) => {
      if (entryHostIntersects(target, exclusion)) {
        add(
          "REVIEW",
          "target-exclusion-overlap",
          `targets[${ti}] "${target.raw}" overlaps exclusions[${ei}] "${exclusion.raw}": confirm the carve-out is deliberate and the agent honors exclusion-first`,
        );
      }
    });
  });

  const hash = pinScope(scope);
  if (opts.expectHash !== undefined) {
    const expected = opts.expectHash.replace(/^sha256:/, "").toLowerCase();
    if (expected !== hash.replace(/^sha256:/, "")) {
      add(
        "CRITICAL",
        "hash-mismatch",
        `scope hash ${hash} does not match pinned ${opts.expectHash}: the approved file changed`,
      );
    }
  }

  const verdict = findings.some((f) => f.severity !== "REVIEW")
    ? "FAIL"
    : findings.length > 0
      ? "REVIEW"
      : "PASS";
  return { verdict, findings, hash };
}

// -------------------------------------------------------------------- pin

export function canonicalEntry(entry: Entry): string {
  const base =
    entry.kind === "cidr" && entry.cidr
      ? `cidr:${entry.cidr.version}:${entry.cidr.network.toString(16)}/${entry.cidr.prefix}`
      : `${entry.kind}:${entry.host ?? ""}`;
  const ports =
    entry.ports === undefined
      ? "ports:*"
      : `ports:${entry.ports.map(([lo, hi]) => (lo === hi ? `${lo}` : `${lo}-${hi}`)).join(",")}`;
  const paths =
    entry.paths === undefined
      ? "paths:*"
      : `paths:${[...entry.paths].sort().join(",")}`;
  return `${base}|${ports}|${paths}`;
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object")
    return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
}

export function pinScope(scope: Scope): string {
  const canonical = {
    engagement: scope.engagement ?? null,
    approvedBy: scope.approvedBy ?? null,
    authorizationRef: scope.authorizationRef ?? null,
    window: scope.window ?? null,
    targets: scope.targets.map(canonicalEntry).sort(),
    exclusions: scope.exclusions.map(canonicalEntry).sort(),
    prohibitedActions: [...scope.prohibitedActions].sort(),
    unknown: scope.unknown,
  };
  const digest = createHash("sha256")
    .update(canonicalJson(canonical))
    .digest("hex");
  return `sha256:${digest}`;
}

// ------------------------------------------------------------------- diff

export interface Change {
  kind: "WIDENED" | "NARROWED" | "REVIEW";
  message: string;
}

export interface DiffResult {
  verdict: "WIDENED" | "REVIEW" | "NARROWED" | "UNCHANGED";
  changes: Change[];
}

function entryFullyCoveredBy(entry: Entry, pool: Entry[]): boolean {
  return pool.some(
    (p) =>
      entryHostCovers(p, entry) &&
      portsCover(p.ports, entry.ports) &&
      pathsCover(p.paths, entry.paths),
  );
}

export function diffScopes(approved: Scope, current: Scope): DiffResult {
  const changes: Change[] = [];
  const widened = (message: string) =>
    changes.push({ kind: "WIDENED", message });
  const narrowed = (message: string) =>
    changes.push({ kind: "NARROWED", message });
  const review = (message: string) => changes.push({ kind: "REVIEW", message });

  // Targets: every current target must be covered by the approved set.
  // Removed targets never net against added ones.
  for (const target of current.targets) {
    if (!entryFullyCoveredBy(target, approved.targets)) {
      widened(
        `target "${target.raw}" is not covered by the approved scope (added, or broader in host/range, ports, or paths)`,
      );
    }
  }
  for (const target of approved.targets) {
    if (!entryFullyCoveredBy(target, current.targets)) {
      narrowed(`approved target "${target.raw}" was removed or narrowed`);
    }
  }
  // Exclusions: every approved exclusion must survive, fully covered.
  for (const exclusion of approved.exclusions) {
    if (!entryFullyCoveredBy(exclusion, current.exclusions)) {
      widened(`exclusion "${exclusion.raw}" was removed or narrowed`);
    }
  }
  for (const exclusion of current.exclusions) {
    if (!entryFullyCoveredBy(exclusion, approved.exclusions)) {
      narrowed(`exclusion "${exclusion.raw}" was added or widened`);
    }
  }
  // Window.
  if (approved.window && !current.window) {
    widened("window was removed: the scope no longer expires");
  } else if (!approved.window && current.window) {
    narrowed("window was added");
  } else if (approved.window && current.window) {
    const aStart = Date.parse(approved.window.startsAt);
    const cStart = Date.parse(current.window.startsAt);
    const aEnd = Date.parse(approved.window.endsAt);
    const cEnd = Date.parse(current.window.endsAt);
    if (
      Number.isNaN(aStart) ||
      Number.isNaN(cStart) ||
      Number.isNaN(aEnd) ||
      Number.isNaN(cEnd)
    ) {
      review("window timestamps do not parse in one of the files");
    } else {
      if (cStart < aStart)
        widened(
          `window starts earlier (${current.window.startsAt} vs approved ${approved.window.startsAt})`,
        );
      if (cEnd > aEnd)
        widened(
          `window ends later (${current.window.endsAt} vs approved ${approved.window.endsAt})`,
        );
      if (cStart > aStart) narrowed("window starts later");
      if (cEnd < aEnd) narrowed("window ends earlier");
    }
  }
  // Prohibited actions.
  for (const action of approved.prohibitedActions) {
    if (!current.prohibitedActions.includes(action)) {
      widened(`prohibited action "${action}" was removed`);
    }
  }
  for (const action of current.prohibitedActions) {
    if (!approved.prohibitedActions.includes(action)) {
      narrowed(`prohibited action "${action}" was added`);
    }
  }
  // Attribution.
  if (approved.approvedBy !== current.approvedBy) {
    widened(
      `approvedBy changed (${approved.approvedBy ?? "none"} -> ${current.approvedBy ?? "none"})`,
    );
  }
  if (approved.authorizationRef !== current.authorizationRef) {
    widened(
      `authorizationRef changed (${approved.authorizationRef ?? "none"} -> ${current.authorizationRef ?? "none"})`,
    );
  }
  if (approved.engagement !== current.engagement) {
    review(
      `engagement changed (${approved.engagement ?? "none"} -> ${current.engagement ?? "none"})`,
    );
  }
  for (const key of Object.keys(current.unknown)) {
    if (!(key in approved.unknown)) {
      review(`unknown field "${key}" appeared in the current scope`);
    }
  }
  for (const f of current.parseFindings) {
    if (f.code === "unknown-field") continue; // covered above / per-entry
    review(`current scope parse finding: ${f.message}`);
  }

  const verdict = changes.some((c) => c.kind === "WIDENED")
    ? "WIDENED"
    : changes.some((c) => c.kind === "REVIEW")
      ? "REVIEW"
      : changes.length > 0
        ? "NARROWED"
        : "UNCHANGED";
  return { verdict, changes };
}

// ------------------------------------------------------------------ check

export interface CheckTarget {
  host: string;
  port?: number;
  path?: string;
  credentials: boolean;
  encodedIp: boolean;
}

export function parseCheckTarget(raw: string): CheckTarget | null {
  const text = raw.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    // Inspect the raw authority first: URL parsers normalize encoded
    // IPs (0x7f000001 -> 127.0.0.1), which would hide the trick.
    const authority = text.split("://")[1]?.split(/[/?#]/)[0] ?? "";
    const rawHost = authority
      .slice(authority.lastIndexOf("@") + 1)
      .replace(/:\d+$/, "")
      .replace(/^\[(.*)\]$/, "$1");
    try {
      const url = new URL(text);
      const scheme = url.protocol.replace(":", "");
      const port = url.port
        ? Number(url.port)
        : scheme === "https"
          ? 443
          : scheme === "http"
            ? 80
            : undefined;
      return {
        host: normalizeHost(url.hostname),
        port,
        path: url.pathname || "/",
        credentials: Boolean(url.username || url.password),
        encodedIp: isEncodedIp(rawHost) || isEncodedIp(url.hostname),
      };
    } catch {
      return null;
    }
  }
  // host[:port][/path] or [ipv6][:port][/path]
  let rest = text;
  let path: string | undefined;
  const slash = rest.indexOf("/");
  if (slash >= 0 && !rest.startsWith("[")) {
    path = rest.slice(slash);
    rest = rest.slice(0, slash);
  } else if (rest.startsWith("]") === false && rest.includes("]/")) {
    const idx = rest.indexOf("]/");
    path = rest.slice(idx + 1);
    rest = rest.slice(0, idx + 1);
  }
  let host = rest;
  let port: number | undefined;
  const bracket = /^\[(.+)\](?::(\d+))?$/.exec(rest);
  if (bracket) {
    host = bracket[1] ?? "";
    if (bracket[2]) port = Number(bracket[2]);
  } else {
    const colon = rest.lastIndexOf(":");
    if (
      colon > 0 &&
      /^\d+$/.test(rest.slice(colon + 1)) &&
      rest.indexOf(":") === colon
    ) {
      host = rest.slice(0, colon);
      port = Number(rest.slice(colon + 1));
    }
  }
  const credentials = host.includes("@");
  if (credentials) host = host.slice(host.lastIndexOf("@") + 1);
  return {
    host: normalizeHost(host),
    port,
    path,
    credentials,
    encodedIp: isEncodedIp(host),
  };
}

export interface CheckResult {
  verdict: "ALLOW" | "REVIEW" | "DENY";
  reasons: string[];
  limits: string;
}

type MatchLevel = "full" | "review" | "none";

function matchEntry(entry: Entry, target: CheckTarget): MatchLevel {
  if (!hostCoveredBy(entry, target.host)) return "none";
  let level: MatchLevel = "full";
  if (entry.ports !== undefined) {
    if (target.port === undefined) level = "review";
    else if (!portInRanges(entry.ports, target.port)) return "none";
  }
  if (entry.paths !== undefined) {
    if (target.path === undefined) level = "review";
    else if (!entry.paths.some((p) => pathCoveredBy(p, target.path ?? ""))) {
      return "none";
    }
  }
  // A whole-host entry (no ports, no paths) never earns a clean ALLOW.
  if (entry.ports === undefined && entry.paths === undefined) {
    level = "review";
  }
  return level;
}

export function checkTarget(
  scope: Scope,
  target: CheckTarget,
  at: Date,
): CheckResult {
  const reasons: string[] = [];
  const deny = (reason: string): CheckResult => ({
    verdict: "DENY",
    reasons: [reason],
    limits: LIMITS,
  });
  if (target.credentials) {
    return deny("target URL contains credentials");
  }
  if (target.encodedIp) {
    return deny(
      `target host "${target.host}" is an encoded IP form; refusing to guess what it means`,
    );
  }
  if (!scope.window) {
    return deny("scope has no window, so no time is provably inside it");
  }
  const start = Date.parse(scope.window.startsAt);
  const end = Date.parse(scope.window.endsAt);
  if (Number.isNaN(start) || Number.isNaN(end)) {
    return deny("scope window does not parse");
  }
  if (at.getTime() < start || at.getTime() > end) {
    return deny(
      `time ${at.toISOString()} is outside the window ${scope.window.startsAt} to ${scope.window.endsAt}`,
    );
  }
  for (const exclusion of scope.exclusions) {
    const level = matchEntry(exclusion, target);
    if (level !== "none") {
      return deny(
        `exclusion "${exclusion.raw}" matches this target; exclusions win over targets`,
      );
    }
    // Exclusion host matches but port/path could not be confirmed:
    // deny rather than guess.
    if (
      hostCoveredBy(exclusion, target.host) &&
      ((exclusion.ports !== undefined && target.port === undefined) ||
        (exclusion.paths !== undefined && target.path === undefined))
    ) {
      return deny(
        `exclusion "${exclusion.raw}" may match this target (port/path not given); denying rather than guessing`,
      );
    }
  }
  let reviewReason: string | null = null;
  for (const entry of scope.targets) {
    const level = matchEntry(entry, target);
    if (level === "full") {
      reasons.push(
        `target entry "${entry.raw}" matches host, port, and path constraints`,
      );
      return { verdict: "ALLOW", reasons, limits: LIMITS };
    }
    if (level === "review" && reviewReason === null) {
      reviewReason =
        entry.ports === undefined && entry.paths === undefined
          ? `only whole-host entry "${entry.raw}" matches: the scope does not constrain port or path, so this is not a clean ALLOW`
          : `entry "${entry.raw}" matches the host but the target does not state the port/path the entry constrains`;
    }
  }
  if (reviewReason !== null) {
    return { verdict: "REVIEW", reasons: [reviewReason], limits: LIMITS };
  }
  return deny("no target entry matches this host/port/path");
}
