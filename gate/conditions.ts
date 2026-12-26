import { isIPv4, isIPv6 } from 'node:net';
import type { GeoLookupResult } from './mmdb.js';

export type GateMode = 'always' | 'require_on_match' | 'bypass_on_match';
export type ConditionSource = 'none' | 'custom' | 'shlink_rule';
export type MatchLogic = 'all' | 'any';

export type GateConditionType =
  | 'ip-address'
  | 'geolocation-country-code'
  | 'geolocation-city-name'
  | 'device'
  | 'user-agent'
  | 'browser'
  | 'language'
  | 'query-param'
  | 'any-value-query-param'
  | 'valueless-query-param'
  | 'before-date'
  | 'after-date';

export type GateCondition = {
  type: GateConditionType;
  matchKey?: string | null;
  matchValue: string;
};

export type ShlinkRuleLike = {
  priority: number;
  longUrl: string;
  conditions: Array<{
    type: string;
    matchKey?: string | null;
    matchValue?: string | null;
  }>;
};

export type LinkPasswordRuleConfig = {
  shortCode: string;
  enabled: boolean;
  passwordHash: string;
  mode: GateMode;
  conditionSource: ConditionSource;
  matchLogic: MatchLogic;
  conditions: GateCondition[];
  shlinkRulePriority: number | null;
  hint: string;
};

export type RequestEvalContext = {
  clientIp: string;
  userAgent: string;
  acceptLanguage: string;
  searchParams: URLSearchParams;
  now?: Date;
  geoLookup?: (ip: string) => GeoLookupResult;
};

export function normalizeClientIp(raw: string | undefined | null): string {
  if (!raw) return '';
  let ip = raw.split(',')[0]?.trim() ?? '';
  if (ip.startsWith('::ffff:')) {
    const v4 = ip.slice(7);
    if (isIPv4(v4)) {
      ip = v4;
    }
  }
  return ip;
}

function ipv4ToBigInt(ip: string): bigint | null {
  if (!isIPv4(ip)) return null;
  const parts = ip.split('.').map(Number);
  return (
    (BigInt(parts[0]) << 24n) |
    (BigInt(parts[1]) << 16n) |
    (BigInt(parts[2]) << 8n) |
    BigInt(parts[3])
  );
}

function ipv6ToBigInt(ip: string): bigint | null {
  if (!isIPv6(ip)) return null;
  let working = ip.toLowerCase();
  const zoneIdx = working.indexOf('%');
  if (zoneIdx >= 0) working = working.slice(0, zoneIdx);

  const lastColon = working.lastIndexOf(':');
  if (lastColon >= 0 && working.slice(lastColon + 1).includes('.')) {
    const v4 = ipv4ToBigInt(working.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 0) return null;

  const groups = [...left, ...Array<string>(Math.max(0, missing)).fill('0'), ...right];
  let out = 0n;
  for (const g of groups) {
    out = (out << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return out;
}

export function matchIpPattern(clientIp: string, rawPattern: string): boolean {
  const ip = normalizeClientIp(clientIp);
  const pattern = rawPattern.trim();
  if (!ip || !pattern) return false;

  // Support comma-separated patterns for convenience
  if (pattern.includes(',')) {
    return pattern.split(',').some((p) => matchIpPattern(ip, p));
  }

  // CIDR notation
  if (pattern.includes('/')) {
    const [base, prefixStr] = pattern.split('/');
    const prefix = Number(prefixStr);
    if (!Number.isInteger(prefix) || prefix < 0) return false;

    if (isIPv4(ip) && isIPv4(base) && prefix <= 32) {
      const ipInt = ipv4ToBigInt(ip)!;
      const baseInt = ipv4ToBigInt(base)!;
      const mask = prefix === 0 ? 0n : ((1n << 32n) - 1n) ^ ((1n << BigInt(32 - prefix)) - 1n);
      return (ipInt & mask) === (baseInt & mask);
    }

    if (isIPv6(ip) && isIPv6(base) && prefix <= 128) {
      const ipInt = ipv6ToBigInt(ip)!;
      const baseInt = ipv6ToBigInt(base)!;
      const mask = prefix === 0 ? 0n : ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - prefix)) - 1n);
      return (ipInt & mask) === (baseInt & mask);
    }
    return false;
  }

  // Shlink wildcard IPv4 notation (e.g. 1.2.3.*)
  if (pattern.includes('*') && isIPv4(ip)) {
    const ipParts = ip.split('.');
    const patParts = pattern.split('.');
    if (patParts.length !== 4) return false;
    return patParts.every((part, idx) => part === '*' || part === ipParts[idx]);
  }

  // Exact match (canonicalize IPv6)
  if (isIPv6(ip) && isIPv6(pattern)) {
    return ipv6ToBigInt(ip) === ipv6ToBigInt(pattern);
  }
  return ip === pattern;
}

function matchDevice(userAgent: string, expected: string): boolean {
  const ua = userAgent.toLowerCase();
  const target = expected.trim().toLowerCase();
  switch (target) {
    case 'android':
      return ua.includes('android');
    case 'ios':
      return /iphone|ipad|ipod/.test(ua);
    case 'mobile':
      return /android|iphone|ipad|ipod|mobile|windows phone/.test(ua);
    case 'desktop':
      return !/android|iphone|ipad|ipod|mobile|windows phone/.test(ua) && ua.length > 0;
    case 'macos':
      return ua.includes('macintosh') || ua.includes('mac os x');
    case 'windows':
      return ua.includes('windows');
    case 'linux':
      return ua.includes('linux') && !ua.includes('android');
    default:
      return ua.includes(target);
  }
}

function matchBrowser(userAgent: string, expected: string): boolean {
  const ua = userAgent.toLowerCase();
  const target = expected.trim().toLowerCase();
  switch (target) {
    case 'edge':
      return ua.includes('edg/') || ua.includes('edge/');
    case 'chrome':
      return ua.includes('chrome/') && !ua.includes('edg/') && !ua.includes('opr/');
    case 'firefox':
      return ua.includes('firefox/');
    case 'safari':
      return ua.includes('safari/') && !ua.includes('chrome/') && !ua.includes('chromium/');
    case 'opera':
      return ua.includes('opr/') || ua.includes('opera');
    default:
      return ua.includes(target);
  }
}

function matchLanguage(acceptLanguage: string, expected: string): boolean {
  const target = expected.trim().toLowerCase();
  if (!target || !acceptLanguage) return false;
  const langs = acceptLanguage
    .split(',')
    .map((part) => part.split(';')[0]?.trim().toLowerCase())
    .filter(Boolean);
  return langs.some((lang) => lang === target || lang.startsWith(`${target}-`));
}

export function evaluateCondition(
  cond: { type: string; matchKey?: string | null; matchValue?: string | null },
  ctx: RequestEvalContext,
): boolean {
  const value = (cond.matchValue ?? '').trim();
  const key = (cond.matchKey ?? '').trim();

  switch (cond.type) {
    case 'ip-address':
      return matchIpPattern(ctx.clientIp, value);

    case 'geolocation-country-code': {
      const geo = ctx.geoLookup?.(ctx.clientIp);
      if (!geo?.countryCode) return false;
      const targets = value
        .split(',')
        .map((v) => v.trim().toUpperCase())
        .filter(Boolean);
      return targets.includes(geo.countryCode.toUpperCase());
    }

    case 'geolocation-city-name': {
      const geo = ctx.geoLookup?.(ctx.clientIp);
      if (!geo?.cityName) return false;
      return geo.cityName.toLowerCase() === value.toLowerCase();
    }

    case 'device':
      return matchDevice(ctx.userAgent, value);

    case 'user-agent':
      return value.length > 0 && ctx.userAgent.toLowerCase().includes(value.toLowerCase());

    case 'browser':
      return matchBrowser(ctx.userAgent, value);

    case 'language':
      return matchLanguage(ctx.acceptLanguage, value);

    case 'query-param':
      return key.length > 0 && ctx.searchParams.get(key) === value;

    case 'any-value-query-param':
      return (key || value).length > 0 && ctx.searchParams.has(key || value);

    case 'valueless-query-param': {
      const k = key || value;
      return k.length > 0 && ctx.searchParams.has(k) && ctx.searchParams.get(k) === '';
    }

    case 'before-date': {
      const target = Date.parse(value);
      if (Number.isNaN(target)) return false;
      return (ctx.now ?? new Date()).getTime() < target;
    }

    case 'after-date': {
      const target = Date.parse(value);
      if (Number.isNaN(target)) return false;
      return (ctx.now ?? new Date()).getTime() > target;
    }

    default:
      return false;
  }
}

export function evaluateConditions(
  conditions: Array<{ type: string; matchKey?: string | null; matchValue?: string | null }>,
  logic: MatchLogic,
  ctx: RequestEvalContext,
): boolean {
  if (conditions.length === 0) return false;
  if (logic === 'any') {
    return conditions.some((c) => evaluateCondition(c, ctx));
  }
  return conditions.every((c) => evaluateCondition(c, ctx));
}

export function findMatchingShlinkRule(
  shlinkRules: ShlinkRuleLike[],
  ctx: RequestEvalContext,
): ShlinkRuleLike | null {
  if (shlinkRules.length === 0) return null;
  const sorted = [...shlinkRules].sort((a, b) => a.priority - b.priority);
  for (const rule of sorted) {
    if (evaluateConditions(rule.conditions, 'all', ctx)) {
      return rule;
    }
  }
  return null;
}

export function evaluateShlinkRules(
  shlinkRules: ShlinkRuleLike[],
  targetPriority: number | null,
  ctx: RequestEvalContext,
): boolean {
  if (shlinkRules.length === 0) return false;
  if (targetPriority && targetPriority > 0) {
    const matchedRule = shlinkRules.find((r) => r.priority === targetPriority);
    if (!matchedRule) return false;
    return evaluateConditions(matchedRule.conditions, 'all', ctx);
  }
  // priority 0 or null => match if ANY Shlink redirect rule on this short link matches
  return shlinkRules.some((r) => evaluateConditions(r.conditions, 'all', ctx));
}

export function shouldRequirePassword(
  rule: Pick<LinkPasswordRuleConfig, 'enabled' | 'mode' | 'conditionSource' | 'matchLogic' | 'conditions' | 'shlinkRulePriority'>,
  ctx: RequestEvalContext,
  shlinkRules: ShlinkRuleLike[] = [],
): boolean {
  if (!rule.enabled) return false;
  if (rule.mode === 'always') return true;

  let matched = false;
  if (rule.conditionSource === 'shlink_rule') {
    matched = evaluateShlinkRules(shlinkRules, rule.shlinkRulePriority, ctx);
  } else if (rule.conditionSource === 'custom') {
    matched = evaluateConditions(rule.conditions, rule.matchLogic, ctx);
  }

  return rule.mode === 'require_on_match' ? matched : !matched;
}
