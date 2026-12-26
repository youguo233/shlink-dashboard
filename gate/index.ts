import { createHash, randomInt } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import http from 'node:http';
import { findMatchingShlinkRule, normalizeClientIp, shouldRequirePassword } from './conditions.js';
import type { GateDataStore } from './db.js';
import { PgGateDataStore } from './db.js';
import type { GeoLookupResult } from './mmdb.js';
import { MmdbReader } from './mmdb.js';
import { signChallengeToken, verifyChallengeToken, verifyLinkPassword } from './password.js';
import {
  BoundedBurstLimiter,
  BoundedLockoutCache,
  isPlausibleShortCode,
  lockCacheKey,
  MAX_GATE_BODY_BYTES,
  MAX_PASSWORD_LENGTH,
  unlockMaxAttempts,
} from './limits.js';
import { DEFAULT_RISK_CONFIG } from './risk.js';
import { renderPasswordPage, renderRateLimitedPage, renderUnlockPage } from './templates.js';

const TURNSTILE_SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const MAX_FORM_BODY_BYTES = MAX_GATE_BODY_BYTES;
const SKIP_SEGMENTS = new Set(['favicon.ico', 'robots.txt', 'rest', '__gate']);

export type GateHandlerDeps = {
  store: GateDataStore;
  upstreamUrl: string;
  challengeSecret: string;
  geoLookup?: (ip: string) => GeoLookupResult;
  verifyTurnstile?: (secretKey: string, token: string, remoteIp: string) => Promise<boolean>;
};

export function isBrowserRequest(req: IncomingMessage): boolean {
  const accept = (req.headers.accept ?? '').toLowerCase();
  const xrw = (req.headers['x-requested-with'] ?? '').toString().toLowerCase();
  const secFetchDest = (req.headers['sec-fetch-dest'] ?? '').toString().toLowerCase();

  if (xrw === 'xmlhttprequest') return false;
  if (secFetchDest === 'empty') return false;

  const htmlIdx = accept.indexOf('text/html');
  if (htmlIdx < 0) return false;

  const jsonIdx = accept.indexOf('application/json');
  if (jsonIdx >= 0 && jsonIdx < htmlIdx) return false;

  return true;
}

export function sanitizeReturnTo(raw: string | null | undefined): string {
  if (!raw) return '/';
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || /[\r\n]/.test(trimmed)) {
    return '/';
  }
  return trimmed;
}



const ACCESS_COOKIE = 'shlink_gate_access';

function accessTtlSeconds(): number {
  const raw = Number(process.env.SHLINK_GATE_ACCESS_TTL_SECONDS ?? '3600');
  if (!Number.isFinite(raw) || raw <= 0) return 3600;
  return Math.floor(raw);
}

export function passwordFingerprint(passwordHash: string): string {
  return createHash('sha256').update(passwordHash).digest('hex').slice(0, 16);
}

function accessCookiePath(shortCode: string): string {
  return `/${encodeURIComponent(shortCode)}`;
}

export function rulePasswordCookieFingerprint(rulePriority: number, passwordHash: string): string {
  return `rule:${rulePriority}:${passwordFingerprint(passwordHash)}`;
}

function buildAccessCookie(shortCode: string, cookieFingerprint: string, secret: string, now = Date.now()): string {
  const ttl = accessTtlSeconds();
  const token = signChallengeToken(
    JSON.stringify({
      shortCode,
      fp: cookieFingerprint,
      exp: now + ttl * 1000,
    }),
    secret,
  );
  return `${ACCESS_COOKIE}=${token}; Path=${accessCookiePath(shortCode)}; Max-Age=${ttl}; HttpOnly; Secure; SameSite=Lax`;
}

export function hasValidAccessCookie(
  req: IncomingMessage,
  secret: string,
  shortCode: string,
  cookieFingerprint: string,
  now = Date.now(),
): boolean {
  const raw = parseCookies(typeof req.headers.cookie === 'string' ? req.headers.cookie : undefined)[ACCESS_COOKIE];
  if (!raw) return false;
  const payload = verifyChallengeToken(raw, secret);
  if (!payload) return false;
  try {
    const parsed = JSON.parse(payload) as { shortCode?: unknown; fp?: unknown; exp?: unknown };
    if (parsed.shortCode !== shortCode) return false;
    if (parsed.fp !== cookieFingerprint) return false;
    if (typeof parsed.exp !== 'number' || parsed.exp <= now) return false;
    return true;
  } catch {
    return false;
  }
}

const CLEARANCE_COOKIE = 'shlink_gate_clearance';

type ClearanceItem = { shortCode: string; exp: number };
type ClearancePayload = { ip: string; items: ClearanceItem[] };

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const name = part.slice(0, eq).trim();
    const value = part.slice(eq + 1).trim();
    if (name) out[name] = value;
  }
  return out;
}

function readClearances(req: IncomingMessage, secret: string, clientIp: string, now = Date.now()): ClearanceItem[] {
  const raw = parseCookies(typeof req.headers.cookie === 'string' ? req.headers.cookie : undefined)[CLEARANCE_COOKIE];
  if (!raw) return [];
  const payload = verifyChallengeToken(raw, secret);
  if (!payload) return [];
  try {
    const parsed = JSON.parse(payload) as ClearancePayload;
    if (parsed.ip !== clientIp || !Array.isArray(parsed.items)) return [];
    return parsed.items.filter((item) => item && typeof item.shortCode === 'string' && item.exp > now);
  } catch {
    return [];
  }
}

export function hasLinkClearance(req: IncomingMessage, secret: string, clientIp: string, shortCode: string): boolean {
  return readClearances(req, secret, clientIp).some((item) => item.shortCode === shortCode);
}

function buildClearanceCookie(
  req: IncomingMessage,
  secret: string,
  clientIp: string,
  shortCode: string,
  ttlMs: number,
): string {
  const now = Date.now();
  const items = readClearances(req, secret, clientIp, now).filter((item) => item.shortCode !== shortCode);
  items.push({ shortCode, exp: now + ttlMs });
  const token = signChallengeToken(JSON.stringify({ ip: clientIp, items } satisfies ClearancePayload), secret);
  const maxAge = Math.max(1, Math.ceil(ttlMs / 1000));
  return `${CLEARANCE_COOKIE}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}

function shortCodeFromReturnTo(returnTo: string): string | null {
  const path = returnTo.split('?')[0] ?? '';
  const match = path.match(/^\/([^/]+)\/?$/);
  if (!match) return null;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
}

function sanitizeShortCode(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const value = raw.trim().replace(/^\/+|\/+$/g, '');
  if (!value || value.includes('/') || value.length > 255) return null;
  return value;
}

function getClientIp(req: IncomingMessage): string {
  const xRealIp = typeof req.headers['x-real-ip'] === 'string' ? req.headers['x-real-ip'] : undefined;
  const xff = typeof req.headers['x-forwarded-for'] === 'string' ? req.headers['x-forwarded-for'] : undefined;
  return normalizeClientIp(xRealIp || xff || req.socket.remoteAddress || '127.0.0.1');
}

function readFormBody(req: IncomingMessage): Promise<URLSearchParams> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > MAX_FORM_BODY_BYTES) {
        req.destroy();
        reject(new Error('Body too large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      resolve(new URLSearchParams(raw));
    });
    req.on('error', reject);
  });
}

function sendHtml(res: ServerResponse, status: number, html: string, extraHeaders: Record<string, string> = {}): void {
  res.writeHead(status, {
    'Content-Type': 'text/html; charset=utf-8',
    'Cache-Control': 'no-store, private',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(html);
}

function sendJson(res: ServerResponse, status: number, data: unknown, extraHeaders: Record<string, string> = {}): void {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store, private',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(JSON.stringify(data));
}

const CLEARANCE_CLEAR_COOKIE =
  'shlink_gate_clearance=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax';

function sendRateLimited(
  res: ServerResponse,
  browser: boolean,
  shortCode: string,
  retryAfterSeconds: number,
  unlockUrl: string,
  distributed: boolean,
  exhausted = false,
  clearClearance = false,
): void {
  const headers: Record<string, string> = { 'Retry-After': String(retryAfterSeconds) };
  if (clearClearance) headers['Set-Cookie'] = CLEARANCE_CLEAR_COOKIE;
  if (browser) {
    sendHtml(
      res,
      429,
      renderRateLimitedPage({ shortCode, retryAfterSeconds, unlockUrl, distributed }),
      headers,
    );
    return;
  }
  sendJson(
    res,
    429,
    {
      error: distributed ? 'link_rate_limited' : 'rate_limited',
      message: exhausted
        ? '验证后的尝试次数已用完，请重新完成验证。'
        : distributed
          ? '该短链接因分布式尝试过多已临时加强保护，请完成验证后继续。'
          : '尝试次数过多，当前 IP 已被临时限制，请完成验证后解除。',
      retry_after: retryAfterSeconds,
      unlock_url: unlockUrl,
    },
    headers,
  );
}

function buildPublicOrigin(req: IncomingMessage): string {
  const proto = (req.headers['x-forwarded-proto'] as string | undefined) || 'https';
  const host = req.headers.host || 'a.hiyyg.com';
  return `${proto}://${host}`;
}

async function defaultVerifyTurnstile(secretKey: string, token: string, remoteIp: string): Promise<boolean> {
  try {
    const body = new URLSearchParams();
    body.set('secret', secretKey);
    body.set('response', token.trim());
    if (remoteIp) body.set('remoteip', remoteIp);
    const resp = await fetch(TURNSTILE_SITEVERIFY_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
      signal: AbortSignal.timeout(5000),
    });
    if (!resp.ok) return false;
    const data = (await resp.json()) as { success?: boolean };
    return Boolean(data.success);
  } catch {
    return false;
  }
}

function createMathChallenge(secret: string): { expression: string; token: string } {
  const a = randomInt(10, 40);
  const b = randomInt(3, 20);
  const answer = String(a + b);
  const exp = Date.now() + 5 * 60 * 1000;
  const token = signChallengeToken(JSON.stringify({ answer, exp }), secret);
  return { expression: `${a} + ${b} = ?`, token };
}

function verifyMathChallenge(token: string, answer: string, secret: string): boolean {
  const payload = verifyChallengeToken(token, secret);
  if (!payload) return false;
  try {
    const parsed = JSON.parse(payload) as { answer?: string; exp?: number };
    if (!parsed.answer || !parsed.exp || Date.now() > parsed.exp) {
      return false;
    }
    return answer.trim() === parsed.answer;
  } catch {
    return false;
  }
}

function proxyToShlink(
  req: IncomingMessage,
  res: ServerResponse,
  upstreamBase: string,
  opts: {
    targetPathAndQuery: string;
    forceGet?: boolean;
    noStore?: boolean;
    clientIp: string;
    setCookie?: string;
  },
): Promise<void> {
  return new Promise((resolve) => {
    const target = new URL(opts.targetPathAndQuery, upstreamBase);
    const headers: Record<string, string | string[]> = {};

    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined) continue;
      const lower = k.toLowerCase();
      // Strip hop-by-hop and password headers
      if (
        lower === 'connection' ||
        lower === 'keep-alive' ||
        lower === 'transfer-encoding' ||
        lower === 'x-link-password' ||
        lower === 'x-short-link-password' ||
        lower === 'x-gate-bypass-token' ||
        (opts.forceGet && (lower === 'content-length' || lower === 'content-type'))
      ) {
        continue;
      }
      headers[k] = v;
    }

    headers['x-real-ip'] = opts.clientIp;
    headers['x-forwarded-for'] = opts.clientIp;
    if (!headers['x-forwarded-proto']) {
      headers['x-forwarded-proto'] = 'https';
    }

    const proxyReq = http.request(
      target,
      {
        method: opts.forceGet ? 'GET' : req.method,
        headers,
      },
      (proxyRes) => {
        const respHeaders: Record<string, string | string[]> = {};
        for (const [k, v] of Object.entries(proxyRes.headers)) {
          if (v !== undefined) {
            respHeaders[k] = v;
          }
        }
        if (opts.noStore) {
          respHeaders['cache-control'] = 'no-store, private';
        }
        if (opts.setCookie) {
          const existing = respHeaders['set-cookie'];
          if (!existing) {
            respHeaders['set-cookie'] = opts.setCookie;
          } else if (Array.isArray(existing)) {
            respHeaders['set-cookie'] = [...existing, opts.setCookie];
          } else {
            respHeaders['set-cookie'] = [existing, opts.setCookie];
          }
        }
        res.writeHead(proxyRes.statusCode ?? 502, respHeaders);
        proxyRes.pipe(res);
        proxyRes.on('end', resolve);
      },
    );

    proxyReq.on('error', () => {
      if (!res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Bad Gateway');
      }
      resolve();
    });

    if (opts.forceGet || req.method === 'GET' || req.method === 'HEAD') {
      proxyReq.end();
    } else {
      req.pipe(proxyReq);
    }
  });
}

function stripPwdFromPath(urlObj: URL): string {
  const cleanParams = new URLSearchParams(urlObj.searchParams);
  cleanParams.delete('pwd');
  const qs = cleanParams.toString();
  return qs ? `${urlObj.pathname}?${qs}` : urlObj.pathname;
}

export function createGateHandler(deps: GateHandlerDeps): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const verifyTurnstile = deps.verifyTurnstile ?? defaultVerifyTurnstile;
  const burstLimiter = new BoundedBurstLimiter({ limit: 20, windowMs: 10_000 });
  const lockoutCache = new BoundedLockoutCache({ ttlMs: 8_000 });
  let requestsSincePrune = 0;

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const clientIp = getClientIp(req);
    const urlObj = new URL(req.url || '/', 'http://gate.local');
    const pathname = urlObj.pathname;

    // 1. Health endpoint
    if (pathname === '/__gate/health') {
      sendJson(res, 200, { ok: true });
      return;
    }

    // 2. CAPTCHA unlock endpoint
    if (pathname === '/__gate/unlock') {
      if (req.method === 'POST' && !burstLimiter.allow('unlock:' + clientIp)) {
        sendJson(res, 429, { error: 'rate_limited', message: '请求过于频繁，请稍后再试。' }, { 'Retry-After': '10' });
        return;
      }
      const turnstile = await deps.store.getTurnstileConfig();

      if (req.method === 'GET') {
        const returnTo = sanitizeReturnTo(urlObj.searchParams.get('return_to'));
        const shortCode =
          sanitizeShortCode(urlObj.searchParams.get('short_code')) ?? shortCodeFromReturnTo(returnTo);
        const mathChallenge = turnstile.enabled ? undefined : createMathChallenge(deps.challengeSecret);
        sendHtml(
          res,
          200,
          renderUnlockPage({
            returnTo,
            shortCode: shortCode ?? undefined,
            turnstileSiteKey: turnstile.enabled ? turnstile.siteKey : undefined,
            mathChallenge,
          }),
        );
        return;
      }

      if (req.method === 'POST') {
        let form: URLSearchParams;
        try {
          form = await readFormBody(req);
        } catch {
          sendHtml(res, 400, renderUnlockPage({ returnTo: '/', error: '请求体过大或格式错误。' }));
          return;
        }
        const returnTo = sanitizeReturnTo(form.get('return_to'));
        const unlockShortCode = sanitizeShortCode(form.get('short_code')) ?? shortCodeFromReturnTo(returnTo);
        let verified = false;

        if (turnstile.enabled) {
          const token = form.get('cf-turnstile-response') ?? '';
          if (token.trim()) {
            verified = await verifyTurnstile(turnstile.secretKey, token, clientIp);
          }
        } else {
          const challengeToken = form.get('challenge_token') ?? '';
          const answer = form.get('challenge_answer') ?? '';
          verified = verifyMathChallenge(challengeToken, answer, deps.challengeSecret);
        }

        if (!verified) {
          const mathChallenge = turnstile.enabled ? undefined : createMathChallenge(deps.challengeSecret);
          sendHtml(
            res,
            400,
            renderUnlockPage({
              returnTo,
              shortCode: unlockShortCode ?? undefined,
              turnstileSiteKey: turnstile.enabled ? turnstile.siteKey : undefined,
              mathChallenge,
              error: '验证未通过，请重试。',
            }),
          );
          return;
        }

        // Do not clear lockouts. A CAPTCHA grants a small server-side attempt budget only.
        await deps.store.grantTempWhitelist(
          clientIp,
          unlockShortCode,
          DEFAULT_RISK_CONFIG.lockDurationMs,
          new Date(),
          unlockMaxAttempts(),
        );
        lockoutCache.invalidateIp(clientIp);

        const extraHeaders: Record<string, string> = {};
        if (unlockShortCode) {
          extraHeaders['Set-Cookie'] = buildClearanceCookie(
            req,
            deps.challengeSecret,
            clientIp,
            unlockShortCode,
            DEFAULT_RISK_CONFIG.lockDurationMs,
          );
        }

        if (returnTo && returnTo !== '/') {
          res.writeHead(303, {
            Location: returnTo,
            'Cache-Control': 'no-store, private',
            ...extraHeaders,
          });
          res.end();
          return;
        }
        sendHtml(res, 200, renderUnlockPage({ returnTo: '/', success: true }));
        return;
      }

      sendJson(res, 405, { error: 'method_not_allowed' });
      return;
    }

    // 3. Identify single-segment short code
    const segMatch = pathname.match(/^\/([^/]+)\/?$/);
    let shortCode: string | null = null;
    if (segMatch) {
      try {
        shortCode = decodeURIComponent(segMatch[1]);
      } catch {
        sendJson(res, 400, { error: 'invalid_short_code' });
        return;
      }
    }
    if (shortCode && !SKIP_SEGMENTS.has(shortCode) && !isPlausibleShortCode(shortCode)) {
      sendJson(res, 400, { error: 'invalid_short_code' });
      return;
    }
    if (!shortCode || SKIP_SEGMENTS.has(shortCode)) {
      await proxyToShlink(req, res, deps.upstreamUrl, {
        targetPathAndQuery: req.url || '/',
        clientIp,
      });
      return;
    }

    requestsSincePrune += 1;
    if (requestsSincePrune >= 50) {
      requestsSincePrune = 0;
      void deps.store.pruneExpiredGateRows?.().catch(() => undefined);
    }

    const bypassTokenEarly =
      typeof req.headers['x-gate-bypass-token'] === 'string' ? req.headers['x-gate-bypass-token'] : null;
    if (!bypassTokenEarly) {
      const cachedLock = lockoutCache.get(lockCacheKey(clientIp, shortCode));
      if (cachedLock) {
        const unlockRel = '/__gate/unlock?return_to=' + encodeURIComponent(pathname);
        sendRateLimited(res, isBrowserRequest(req), shortCode, cachedLock.retryAfterSeconds, unlockRel, false);
        return;
      }
    }

    // 4. Lookup active link-level password rule and per-redirect-rule password overrides
    const [rule, redirectRulePasswords] = await Promise.all([
      deps.store.getActiveRule(shortCode),
      deps.store.getRedirectRulePasswords ? deps.store.getRedirectRulePasswords(shortCode) : Promise.resolve([]),
    ]);
    if (!rule && redirectRulePasswords.length === 0) {
      await proxyToShlink(req, res, deps.upstreamUrl, {
        targetPathAndQuery: req.url || '/',
        clientIp,
      });
      return;
    }

    // 5. Evaluate per-redirect-rule passwords first, then fall back to link-level rule
    const cleanParams = new URLSearchParams(urlObj.searchParams);
    cleanParams.delete('pwd');
    const evalCtx = {
      clientIp,
      userAgent: (req.headers['user-agent'] ?? '').toString(),
      acceptLanguage: (req.headers['accept-language'] ?? '').toString(),
      searchParams: cleanParams,
      geoLookup: deps.geoLookup,
    };

    const needsShlinkRules =
      redirectRulePasswords.length > 0 || (rule !== null && rule.mode !== 'always' && rule.conditionSource === 'shlink_rule');
    const shlinkRules = needsShlinkRules ? await deps.store.getShlinkRedirectRules(shortCode) : [];
    const cleanTargetPath = stripPwdFromPath(urlObj);

    let activePasswordHash: string | null = null;
    let activeHint = '';
    let activeCookieFp = '';

    const matchedShlinkRule =
      redirectRulePasswords.length > 0 ? findMatchingShlinkRule(shlinkRules, evalCtx) : null;
    const matchedRulePwd = matchedShlinkRule
      ? redirectRulePasswords.find((p) => p.enabled && p.rulePriority === matchedShlinkRule.priority)
      : undefined;

    if (matchedRulePwd) {
      if (matchedRulePwd.action === 'bypass_link_password') {
        await proxyToShlink(req, res, deps.upstreamUrl, {
          targetPathAndQuery: cleanTargetPath,
          noStore: true,
          clientIp,
        });
        return;
      }
      if (matchedRulePwd.action === 'require_password' && matchedRulePwd.passwordHash) {
        activePasswordHash = matchedRulePwd.passwordHash;
        activeHint = matchedRulePwd.hint;
        activeCookieFp = rulePasswordCookieFingerprint(matchedRulePwd.rulePriority, matchedRulePwd.passwordHash);
      }
    }

    if (!activePasswordHash) {
      const required = rule ? shouldRequirePassword(rule, evalCtx, shlinkRules) : false;
      if (!required || !rule) {
        await proxyToShlink(req, res, deps.upstreamUrl, {
          targetPathAndQuery: cleanTargetPath,
          noStore: true,
          clientIp,
        });
        return;
      }
      activePasswordHash = rule.passwordHash;
      activeHint = rule.hint;
      activeCookieFp = passwordFingerprint(rule.passwordHash);
    }

    // 6. Anti-brute-force lockout check
    const browser = isBrowserRequest(req);
    const lockStatus = await deps.store.checkLock(clientIp, shortCode);
    const unlockRelUrl = `/__gate/unlock?return_to=${encodeURIComponent(cleanTargetPath)}`;
    const linkUnlockRelUrl = `/__gate/unlock?return_to=${encodeURIComponent(cleanTargetPath)}&short_code=${encodeURIComponent(shortCode)}`;
    const bypassToken =
      typeof req.headers['x-gate-bypass-token'] === 'string' ? req.headers['x-gate-bypass-token'] : null;
    const riskBypassed = await deps.store.isRiskBypassed(clientIp, shortCode, bypassToken);
    const captchaUnlock = riskBypassed
      ? null
      : await deps.store.getActiveCaptchaUnlock(clientIp, shortCode);
    const unlockAllows = Boolean(captchaUnlock && captchaUnlock.remainingAttempts > 0);
    // The clearance cookie is never sufficient by itself. Only an unexpired Postgres
    // unlock row with remaining_attempts > 0 may pass a lockout.
    const cleared = riskBypassed || unlockAllows;

    if (!riskBypassed && !unlockAllows && lockStatus.ipLocked) {
      lockoutCache.set(lockCacheKey(clientIp, shortCode), lockStatus.retryAfterSeconds);
      if (browser) {
        sendHtml(
          res,
          429,
          renderRateLimitedPage({
            shortCode,
            retryAfterSeconds: lockStatus.retryAfterSeconds,
            unlockUrl: unlockRelUrl,
          }),
          { 'Retry-After': String(lockStatus.retryAfterSeconds) },
        );
      } else {
        sendJson(
          res,
          429,
          {
            error: 'rate_limited',
            message: '尝试次数过多，当前 IP 已被临时限制，请完成验证后解除。',
            retry_after: lockStatus.retryAfterSeconds,
            unlock_url: `${buildPublicOrigin(req)}${unlockRelUrl}`,
          },
          { 'Retry-After': String(lockStatus.retryAfterSeconds) },
        );
      }
      return;
    }

    if (!riskBypassed && !unlockAllows && lockStatus.linkLocked) {
      lockoutCache.set(lockCacheKey(clientIp, shortCode), lockStatus.linkRetryAfterSeconds);
      if (browser) {
        sendHtml(
          res,
          429,
          renderRateLimitedPage({
            shortCode,
            retryAfterSeconds: lockStatus.linkRetryAfterSeconds,
            unlockUrl: linkUnlockRelUrl,
            distributed: true,
          }),
          { 'Retry-After': String(lockStatus.linkRetryAfterSeconds) },
        );
      } else {
        sendJson(
          res,
          429,
          {
            error: 'link_rate_limited',
            message: '该短链接因分布式尝试过多已临时加强保护，请完成验证后继续。',
            retry_after: lockStatus.linkRetryAfterSeconds,
            unlock_url: `${buildPublicOrigin(req)}${linkUnlockRelUrl}`,
          },
          { 'Retry-After': String(lockStatus.linkRetryAfterSeconds) },
        );
      }
      return;
    }

    // 7. Extract submitted password from header, query, or form POST
    const headerPwd =
      (typeof req.headers['x-link-password'] === 'string' ? req.headers['x-link-password'] : undefined) ??
      (typeof req.headers['x-short-link-password'] === 'string' ? req.headers['x-short-link-password'] : undefined);
    const queryPwd = urlObj.searchParams.get('pwd');

    let formPwd: string | null = null;
    if (
      req.method === 'POST' &&
      (req.headers['content-type'] ?? '').toLowerCase().includes('application/x-www-form-urlencoded')
    ) {
      try {
        const form = await readFormBody(req);
        formPwd = form.get('pwd');
      } catch {
        // ignore malformed body
      }
    }

    const providedPwd = headerPwd ?? queryPwd ?? formPwd;
    const accessGranted = hasValidAccessCookie(req, deps.challengeSecret, shortCode, activeCookieFp);

    if ((providedPwd === null || providedPwd === undefined || providedPwd === '') && accessGranted) {
      await proxyToShlink(req, res, deps.upstreamUrl, {
        targetPathAndQuery: cleanTargetPath,
        forceGet: req.method === 'POST',
        noStore: true,
        clientIp,
      });
      return;
    }

    if (providedPwd === null || providedPwd === undefined || providedPwd === '') {
      if (browser) {
        sendHtml(
          res,
          401,
          renderPasswordPage({
            shortCode,
            hint: activeHint,
            actionUrl: cleanTargetPath,
          }),
        );
      } else {
        sendJson(res, 401, {
          error: 'password_required',
          message: '访问此短链接需要提供密码。',
          accepted_methods: {
            query_param: 'pwd',
            headers: ['X-Link-Password', 'X-Short-Link-Password'],
          },
        });
      }
      return;
    }

    // 8. Verify password
    if (providedPwd.length > MAX_PASSWORD_LENGTH) {
      sendJson(res, 400, { error: 'invalid_password', message: '密码过长。' });
      return;
    }
    if (!burstLimiter.allow('pwd:' + clientIp)) {
      sendRateLimited(res, browser, shortCode, 10, unlockRelUrl, false);
      return;
    }
    const valid = verifyLinkPassword(providedPwd, activePasswordHash);
    if (valid) {
      await deps.store.clearLinkFailures(clientIp, shortCode);
      await proxyToShlink(req, res, deps.upstreamUrl, {
        targetPathAndQuery: cleanTargetPath,
        forceGet: req.method === 'POST',
        noStore: true,
        clientIp,
        setCookie: buildAccessCookie(shortCode, activeCookieFp, deps.challengeSecret),
      });
      return;
    }

    // 9. Wrong password -> record failure & check if newly locked
    if (!riskBypassed && captchaUnlock) {
      const remaining = await deps.store.consumeCaptchaUnlockAttempt(clientIp, shortCode);
      const failRes = await deps.store.recordFailure(clientIp, shortCode);
      if (remaining === null || remaining <= 0) {
        await deps.store.relockAfterUnlockExhausted(clientIp, shortCode);
        const retry = Math.max(1, failRes.retryAfterSeconds || 60);
        lockoutCache.set(lockCacheKey(clientIp, shortCode), retry);
        sendRateLimited(res, browser, shortCode, retry, unlockRelUrl, false, true, true);
        return;
      }
      if (browser) {
        sendHtml(
          res,
          401,
          renderPasswordPage({
            shortCode,
            hint: activeHint,
            error: '密码错误，请重试。',
            remainingAttempts: remaining,
            actionUrl: cleanTargetPath,
          }),
        );
      } else {
        sendJson(res, 401, {
          error: 'invalid_password',
          message: '密码错误。',
          remaining_attempts: remaining,
          accepted_methods: {
            query_param: 'pwd',
            headers: ['X-Link-Password', 'X-Short-Link-Password'],
          },
        });
      }
      return;
    }

    if (riskBypassed) {
      if (browser) {
        sendHtml(
          res,
          401,
          renderPasswordPage({
            shortCode,
            hint: activeHint,
            error: '密码错误，请重试。',
            actionUrl: cleanTargetPath,
          }),
        );
      } else {
        sendJson(res, 401, {
          error: 'invalid_password',
          message: '密码错误。',
          accepted_methods: {
            query_param: 'pwd',
            headers: ['X-Link-Password', 'X-Short-Link-Password'],
          },
        });
      }
      return;
    }

    const failRes = await deps.store.recordFailure(clientIp, shortCode);
    const blockedByLink = failRes.linkLocked && !cleared;
    if (failRes.ipLocked || blockedByLink) {
      const distributedOnly = blockedByLink && !failRes.ipLocked;
      const unlockTarget = distributedOnly ? linkUnlockRelUrl : unlockRelUrl;
      if (browser) {
        sendHtml(
          res,
          429,
          renderRateLimitedPage({
            shortCode,
            retryAfterSeconds: failRes.retryAfterSeconds,
            unlockUrl: unlockTarget,
            distributed: distributedOnly,
          }),
          { 'Retry-After': String(failRes.retryAfterSeconds) },
        );
      } else {
        sendJson(
          res,
          429,
          distributedOnly
            ? {
                error: 'link_rate_limited',
                message: '该短链接因分布式尝试过多已临时加强保护，请完成验证后继续。',
                retry_after: failRes.retryAfterSeconds,
                unlock_url: `${buildPublicOrigin(req)}${unlockTarget}`,
              }
            : {
                error: 'rate_limited',
                message: '尝试次数过多，当前 IP 已被临时限制，请完成验证后解除。',
                retry_after: failRes.retryAfterSeconds,
                unlock_url: `${buildPublicOrigin(req)}${unlockTarget}`,
              },
          { 'Retry-After': String(failRes.retryAfterSeconds) },
        );
      }
      return;
    }

    if (browser) {
      sendHtml(
        res,
        401,
        renderPasswordPage({
          shortCode,
          hint: activeHint,
          error: '密码错误，请重试。',
          remainingAttempts: failRes.remainingAttempts,
          actionUrl: cleanTargetPath,
        }),
      );
    } else {
      sendJson(res, 401, {
        error: 'invalid_password',
        message: '密码错误。',
        remaining_attempts: failRes.remainingAttempts,
        accepted_methods: {
          query_param: 'pwd',
          headers: ['X-Link-Password', 'X-Short-Link-Password'],
        },
      });
    }
  };
}

export function startGateServer(): http.Server | null {
  const gatePortRaw = process.env.SHLINK_GATE_PORT;
  if (!gatePortRaw) {
    return null;
  }

  const port = Number(gatePortRaw);
  const upstreamUrl = process.env.SHLINK_UPSTREAM_URL || 'http://shlink:8080';
  const dbDriver = process.env.SHLINK_DASHBOARD_DB_DRIVER || 'sqlite';

  if (dbDriver !== 'postgres') {
    console.warn('[link-gate] Skipping gate server because DB driver is not postgres.');
    return null;
  }

  const store = new PgGateDataStore({
    host: process.env.SHLINK_DASHBOARD_DB_HOST || 'postgres',
    port: Number(process.env.SHLINK_DASHBOARD_DB_PORT || '5432'),
    database: process.env.SHLINK_DASHBOARD_DB_NAME || 'shlink_dashboard',
    user: process.env.SHLINK_DASHBOARD_DB_USER || 'dashboard',
    password: process.env.SHLINK_DASHBOARD_DB_PASSWORD || '',
    ssl: process.env.SHLINK_DASHBOARD_DB_USE_ENCRYPTION === 'true',
    shlinkUpstreamUrl: upstreamUrl,
  });

  const geoPath = process.env.SHLINK_GEOLITE_DB_PATH || '/etc/shlink/data/GeoLite2-City.mmdb';
  const mmdb = MmdbReader.open(geoPath);
  if (mmdb) {
    console.log(`[link-gate] Loaded MMDB reader (file-backed) from ${geoPath}`);
  } else {
    console.warn(`[link-gate] MMDB file not available at ${geoPath}; geo conditions will not match.`);
  }

  const challengeSecret =
    process.env.SHLINK_DASHBOARD_SESSION_SECRETS?.split(',')[0]?.trim() || 'shlink-gate-fallback-secret';

  const handler = createGateHandler({
    store,
    upstreamUrl,
    challengeSecret,
    geoLookup: mmdb ? (ip) => mmdb.lookup(ip) : undefined,
  });

  const server = http.createServer((req, res) => {
    handler(req, res).catch((err) => {
      console.error('[link-gate] Unhandled request error:', err);
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Internal Server Error');
      }
    });
  });

  server.listen(port, () => {
    console.log(`[link-gate] Listening on http://0.0.0.0:${port} -> ${upstreamUrl}`);
  });

  return server;
}
