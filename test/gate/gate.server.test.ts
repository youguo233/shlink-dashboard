import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  evaluateCondition,
  matchIpPattern,
  normalizeClientIp,
  shouldRequirePassword,
} from '../../gate/conditions';
import type { GateDataStore, TurnstileConfig } from '../../gate/db';
import { createGateHandler, isBrowserRequest, sanitizeReturnTo } from '../../gate/index';
import { hashLinkPassword, signChallengeToken, verifyLinkPassword } from '../../gate/password';
import { MemoryRiskStore } from '../../gate/risk';
import { MemoryCaptchaUnlocks } from './memory-unlocks';

describe('gate/password', () => {
  it('hashes with random salt and verifies securely', () => {
    const h1 = hashLinkPassword('secret123');
    const h2 = hashLinkPassword('secret123');
    expect(h1).not.toBe(h2);
    expect(h1.startsWith('scrypt$')).toBe(true);
    expect(verifyLinkPassword('secret123', h1)).toBe(true);
    expect(verifyLinkPassword('wrong', h1)).toBe(false);
    expect(verifyLinkPassword('secret123', 'invalid-hash')).toBe(false);
  });
});

describe('gate/conditions', () => {
  it('matches exact IP, CIDR, wildcard, and IPv6', () => {
    expect(normalizeClientIp('::ffff:1.2.3.4')).toBe('1.2.3.4');
    expect(matchIpPattern('1.2.3.4', '1.2.3.4')).toBe(true);
    expect(matchIpPattern('1.2.3.4', '1.2.3.0/24')).toBe(true);
    expect(matchIpPattern('1.2.4.4', '1.2.3.0/24')).toBe(false);
    expect(matchIpPattern('1.2.3.99', '1.2.3.*')).toBe(true);
    expect(matchIpPattern('2001:db8::1', '2001:db8::/32')).toBe(true);
    expect(matchIpPattern('2001:db9::1', '2001:db8::/32')).toBe(false);
  });

  it('evaluates geo, device, query, and linked Shlink redirect rules', () => {
    const ctx = {
      clientIp: '114.114.114.114',
      userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/120.0.0.0 Safari/537.36',
      acceptLanguage: 'zh-CN,zh;q=0.9',
      searchParams: new URLSearchParams('src=internal'),
      geoLookup: () => ({ countryCode: 'CN', cityName: 'Beijing' }),
    };

    expect(evaluateCondition({ type: 'geolocation-country-code', matchValue: 'CN' }, ctx)).toBe(true);
    expect(evaluateCondition({ type: 'geolocation-country-code', matchValue: 'US' }, ctx)).toBe(false);
    expect(evaluateCondition({ type: 'device', matchValue: 'desktop' }, ctx)).toBe(true);
    expect(evaluateCondition({ type: 'query-param', matchKey: 'src', matchValue: 'internal' }, ctx)).toBe(true);

    // require_on_match
    expect(
      shouldRequirePassword(
        {
          enabled: true,
          mode: 'require_on_match',
          conditionSource: 'custom',
          matchLogic: 'all',
          conditions: [{ type: 'geolocation-country-code', matchValue: 'CN' }],
          shlinkRulePriority: null,
        },
        ctx,
      ),
    ).toBe(true);

    // bypass_on_match
    expect(
      shouldRequirePassword(
        {
          enabled: true,
          mode: 'bypass_on_match',
          conditionSource: 'custom',
          matchLogic: 'all',
          conditions: [{ type: 'geolocation-country-code', matchValue: 'CN' }],
          shlinkRulePriority: null,
        },
        ctx,
      ),
    ).toBe(false);

    // shlink_rule link
    expect(
      shouldRequirePassword(
        {
          enabled: true,
          mode: 'require_on_match',
          conditionSource: 'shlink_rule',
          matchLogic: 'all',
          conditions: [],
          shlinkRulePriority: 1,
        },
        ctx,
        [
          {
            priority: 1,
            longUrl: 'https://example.com/cn',
            conditions: [{ type: 'geolocation-country-code', matchValue: 'CN' }],
          },
        ],
      ),
    ).toBe(true);
  });
});

describe('gate HTTP handler end-to-end', () => {
  let upstreamServer: http.Server;
  let gateServer: http.Server;
  let gateUrl = '';
  let lastUpstreamUrl = '';
  let lastUpstreamHeaders: http.IncomingHttpHeaders = {};
  let turnstileConfig: TurnstileConfig = { enabled: false, siteKey: '', secretKey: '' };

  const unlocks = new MemoryCaptchaUnlocks();
  const risk = new MemoryRiskStore({
    perLinkMaxFails: 3,
    perLinkWindowMs: 60_000,
    globalIpMaxFails: 10,
    globalIpWindowMs: 60_000,
    lockDurationMs: 60_000,
  });

  let secretHash = hashLinkPassword('my-pass');

  const store: GateDataStore = {
    async getActiveRule(shortCode) {
      if (shortCode === 'protected') {
        return {
          shortCode: 'protected',
          enabled: true,
          passwordHash: secretHash,
          mode: 'always',
          conditionSource: 'none',
          matchLogic: 'all',
          conditions: [],
          shlinkRulePriority: null,
          hint: '测试提示',
        };
      }
      if (shortCode === 'protected-b') {
        return {
          shortCode: 'protected-b',
          enabled: true,
          passwordHash: secretHash,
          mode: 'always',
          conditionSource: 'none',
          matchLogic: 'all',
          conditions: [],
          shlinkRulePriority: null,
          hint: '',
        };
      }
      if (shortCode === 'cond-cn') {
        return {
          shortCode: 'cond-cn',
          enabled: true,
          passwordHash: secretHash,
          mode: 'require_on_match',
          conditionSource: 'custom',
          matchLogic: 'all',
          conditions: [{ type: 'geolocation-country-code', matchValue: 'CN' }],
          shlinkRulePriority: null,
          hint: '',
        };
      }
      return null;
    },
    async getTurnstileConfig() {
      return turnstileConfig;
    },
    async getShlinkRedirectRules() {
      return [];
    },
    checkLock: (ip, sc, now) => risk.checkLock(ip, sc, now),
    recordFailure: (ip, sc, now) => risk.recordFailure(ip, sc, now),
    clearLinkFailures: (ip, sc) => risk.clearLinkFailures(ip, sc),
    unlockIp: (ip) => risk.unlockIp(ip),
    async isRiskBypassed() { return false; },
    grantTempWhitelist: (ip, sc, ttl, now, remaining) => unlocks.grant(ip, sc, ttl, now, remaining),
    getActiveCaptchaUnlock: (ip, sc, now) => unlocks.getActive(ip, sc, now),
    consumeCaptchaUnlockAttempt: (ip, sc, now) => unlocks.consume(ip, sc, now),
    relockAfterUnlockExhausted: (ip, sc, now) => risk.relockAfterUnlockExhausted(ip, sc, now),
    async pruneExpiredGateRows() {},
    async close() {},
  };

  beforeAll(async () => {
    upstreamServer = http.createServer((req, res) => {
      lastUpstreamUrl = req.url || '';
      lastUpstreamHeaders = req.headers;
      res.writeHead(302, { Location: 'https://target.example.com/dest' });
      res.end();
    });
    await new Promise<void>((r) => upstreamServer.listen(0, '127.0.0.1', r));
    const upstreamAddr = upstreamServer.address();
    const upstreamPort = typeof upstreamAddr === 'object' && upstreamAddr ? upstreamAddr.port : 0;

    const handler = createGateHandler({
      store,
      upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
      challengeSecret: 'test-secret',
      geoLookup: (ip) => (ip === '114.114.114.114' ? { countryCode: 'CN' } : { countryCode: 'US' }),
      verifyTurnstile: async (_s, token) => token === 'valid-ts-token',
    });

    gateServer = http.createServer((req, res) => {
      handler(req, res);
    });
    await new Promise<void>((r) => gateServer.listen(0, '127.0.0.1', r));
    const gateAddr = gateServer.address();
    const gatePort = typeof gateAddr === 'object' && gateAddr ? gateAddr.port : 0;
    gateUrl = `http://127.0.0.1:${gatePort}`;
  });

  afterAll(async () => {
    await new Promise<void>((r) => gateServer.close(() => r()));
    await new Promise<void>((r) => upstreamServer.close(() => r()));
  });

  it('passes unprotected short links through transparently', async () => {
    const resp = await fetch(`${gateUrl}/open?foo=bar`, { redirect: 'manual' });
    expect(resp.status).toBe(302);
    expect(resp.headers.get('location')).toBe('https://target.example.com/dest');
    expect(lastUpstreamUrl).toBe('/open?foo=bar');
  });

  it('returns 401 HTML for browser and 401 JSON for API when password is missing', async () => {
    const browserResp = await fetch(`${gateUrl}/protected`, {
      headers: { Accept: 'text/html,application/xhtml+xml' },
      redirect: 'manual',
    });
    expect(browserResp.status).toBe(401);
    expect(browserResp.headers.get('content-type')).toContain('text/html');
    expect(browserResp.headers.get('cache-control')).toContain('no-store');
    const html = await browserResp.text();
    expect(html).toContain('请输入访问密码');
    expect(html).toContain('测试提示');

    const apiResp = await fetch(`${gateUrl}/protected`, {
      headers: { Accept: 'application/json' },
      redirect: 'manual',
    });
    expect(apiResp.status).toBe(401);
    const json = (await apiResp.json()) as { error: string; accepted_methods: { query_param: string } };
    expect(json.error).toBe('password_required');
    expect(json.accepted_methods.query_param).toBe('pwd');
  });

  it('accepts ?pwd= (stripping pwd before upstream), X-Link-Password header, and form POST', async () => {
    const qResp = await fetch(`${gateUrl}/protected?pwd=my-pass&keep=1`, { redirect: 'manual' });
    expect(qResp.status).toBe(302);
    expect(qResp.headers.get('cache-control')).toContain('no-store');
    expect(lastUpstreamUrl).toBe('/protected?keep=1');

    const hResp = await fetch(`${gateUrl}/protected`, {
      headers: { 'X-Link-Password': 'my-pass' },
      redirect: 'manual',
    });
    expect(hResp.status).toBe(302);
    expect(lastUpstreamHeaders['x-link-password']).toBeUndefined();

    const postResp = await fetch(`${gateUrl}/protected`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'text/html' },
      body: 'pwd=my-pass',
      redirect: 'manual',
    });
    expect(postResp.status).toBe(302);
  });

  it('enforces conditional rules based on GeoIP', async () => {
    const usResp = await fetch(`${gateUrl}/cond-cn`, {
      headers: { 'X-Real-IP': '8.8.8.8', Accept: 'application/json' },
      redirect: 'manual',
    });
    expect(usResp.status).toBe(302);

    const cnResp = await fetch(`${gateUrl}/cond-cn`, {
      headers: { 'X-Real-IP': '114.114.114.114', Accept: 'application/json' },
      redirect: 'manual',
    });
    expect(cnResp.status).toBe(401);
  });

  it('locks IP after repeated failures and unlocks via CAPTCHA', async () => {
    const ip = '203.0.113.55';
    for (let i = 0; i < 2; i++) {
      const r = await fetch(`${gateUrl}/protected?pwd=bad`, {
        headers: { 'X-Real-IP': ip, Accept: 'application/json' },
        redirect: 'manual',
      });
      expect(r.status).toBe(401);
    }

    // 3rd failure triggers lockout -> 429
    const lockedJson = await fetch(`${gateUrl}/protected?pwd=bad`, {
      headers: { 'X-Real-IP': ip, Accept: 'application/json' },
      redirect: 'manual',
    });
    expect(lockedJson.status).toBe(429);
    const body = (await lockedJson.json()) as { error: string; unlock_url: string };
    expect(body.error).toBe('rate_limited');
    expect(body.unlock_url).toContain('/__gate/unlock');

    // Browser sees 429 HTML
    const lockedHtml = await fetch(`${gateUrl}/protected`, {
      headers: { 'X-Real-IP': ip, Accept: 'text/html' },
      redirect: 'manual',
    });
    expect(lockedHtml.status).toBe(429);
    expect(await lockedHtml.text()).toContain('/__gate/unlock');

    // Unlock using Turnstile
    turnstileConfig = { enabled: true, siteKey: 'site-123', secretKey: 'sec-123' };
    const unlockPage = await fetch(`${gateUrl}/__gate/unlock?return_to=%2Fprotected`, {
      headers: { 'X-Real-IP': ip },
    });
    expect(unlockPage.status).toBe(200);
    expect(await unlockPage.text()).toContain('site-123');

    const unlockSubmit = await fetch(`${gateUrl}/__gate/unlock`, {
      method: 'POST',
      headers: { 'X-Real-IP': ip, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'return_to=%2Fprotected&cf-turnstile-response=valid-ts-token',
      redirect: 'manual',
    });
    expect(unlockSubmit.status).toBe(303);
    expect(unlockSubmit.headers.get('location')).toBe('/protected');

    // Now IP is unlocked and valid password succeeds!
    const afterUnlock = await fetch(`${gateUrl}/protected?pwd=my-pass`, {
      headers: { 'X-Real-IP': ip },
      redirect: 'manual',
    });
    expect(afterUnlock.status).toBe(302);
  });

  it('sanitizes return_to and detects browser vs API requests', () => {
    expect(sanitizeReturnTo('/abc?x=1')).toBe('/abc?x=1');
    expect(sanitizeReturnTo('https://evil.com')).toBe('/');
    expect(sanitizeReturnTo('//evil.com')).toBe('/');
    expect(isBrowserRequest({ headers: { accept: 'text/html,*/*' } } as http.IncomingMessage)).toBe(true);
    expect(isBrowserRequest({ headers: { accept: 'application/json,text/html' } } as http.IncomingMessage)).toBe(false);
    expect(isBrowserRequest({ headers: { accept: '*/*' } } as http.IncomingMessage)).toBe(false);
  });

  it('sets a signed access cookie after password verification and accepts it on repeat visits', async () => {
    const verified = await fetch(`${gateUrl}/protected`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'text/html' },
      body: 'pwd=my-pass',
      redirect: 'manual',
    });
    expect(verified.status).toBe(302);
    expect(verified.headers.get('cache-control')).toContain('no-store');
    expect(verified.headers.get('cache-control')).toContain('private');
    const setCookie = verified.headers.get('set-cookie') ?? '';
    expect(setCookie).toContain('shlink_gate_access=');
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('Secure');
    expect(setCookie).toContain('SameSite=Lax');
    expect(setCookie).toContain('Path=/protected');
    expect(setCookie).toContain('Max-Age=3600');
    const cookie = setCookie.split(';')[0];

    const repeat = await fetch(`${gateUrl}/protected`, {
      headers: { Accept: 'text/html', Cookie: cookie },
      redirect: 'manual',
    });
    expect(repeat.status).toBe(302);
    expect(repeat.headers.get('location')).toBe('https://target.example.com/dest');
    expect(repeat.headers.get('cache-control')).toContain('no-store');
    expect(repeat.headers.get('cache-control')).toContain('private');
  });

  it('rejects an expired access cookie', async () => {
    const { passwordFingerprint } = await import('../../gate/index');
    const token = signChallengeToken(
      JSON.stringify({
        shortCode: 'protected',
        fp: passwordFingerprint(secretHash),
        exp: Date.now() - 1000,
      }),
      'test-secret',
    );
    const resp = await fetch(`${gateUrl}/protected`, {
      headers: { Accept: 'application/json', Cookie: `shlink_gate_access=${token}` },
      redirect: 'manual',
    });
    expect(resp.status).toBe(401);
  });

  it('does not let an access cookie for one short code unlock another', async () => {
    const verified = await fetch(`${gateUrl}/protected?pwd=my-pass`, { redirect: 'manual' });
    expect(verified.status).toBe(302);
    const cookie = (verified.headers.get('set-cookie') ?? '').split(';')[0];
    expect(cookie.startsWith('shlink_gate_access=')).toBe(true);

    const other = await fetch(`${gateUrl}/protected-b`, {
      headers: { Accept: 'application/json', Cookie: cookie },
      redirect: 'manual',
    });
    expect(other.status).toBe(401);
  });

  it('invalidates previously issued access cookies when the link password changes', async () => {
    const verified = await fetch(`${gateUrl}/protected?pwd=my-pass`, { redirect: 'manual' });
    const cookie = (verified.headers.get('set-cookie') ?? '').split(';')[0];
    const before = await fetch(`${gateUrl}/protected`, {
      headers: { Accept: 'application/json', Cookie: cookie },
      redirect: 'manual',
    });
    expect(before.status).toBe(302);

    secretHash = hashLinkPassword('changed-pass');
    const after = await fetch(`${gateUrl}/protected`, {
      headers: { Accept: 'application/json', Cookie: cookie },
      redirect: 'manual',
    });
    expect(after.status).toBe(401);
    secretHash = hashLinkPassword('my-pass');
  });

});


describe('gate per-redirect-rule passwords', () => {
  let upstreamServer: http.Server;
  let gateServer: http.Server;
  let gateUrl = '';

  let rule1Hash = hashLinkPassword('pass-rule-1');
  const rule2Hash = hashLinkPassword('pass-rule-2');
  const linkDefaultHash = hashLinkPassword('pass-link-default');

  const unlocks = new MemoryCaptchaUnlocks();
  const risk = new MemoryRiskStore({
    perLinkMaxFails: 10,
    perLinkWindowMs: 60_000,
    globalIpMaxFails: 20,
    globalIpWindowMs: 60_000,
    lockDurationMs: 60_000,
  });

  const store: GateDataStore = {
    async getActiveRule(shortCode) {
      if (shortCode === 'multi-with-default') {
        return {
          shortCode: 'multi-with-default',
          enabled: true,
          passwordHash: linkDefaultHash,
          mode: 'always',
          conditionSource: 'none',
          matchLogic: 'all',
          conditions: [],
          shlinkRulePriority: null,
          hint: 'link-default-hint',
        };
      }
      return null;
    },
    async getRedirectRulePasswords(shortCode) {
      if (shortCode === 'multi-only-rules') {
        return [
          {
            shortCode: 'multi-only-rules',
            rulePriority: 1,
            action: 'require_password',
            passwordHash: rule1Hash,
            hint: 'rule-1-hint',
            enabled: true,
          },
          {
            shortCode: 'multi-only-rules',
            rulePriority: 2,
            action: 'require_password',
            passwordHash: rule2Hash,
            hint: 'rule-2-hint',
            enabled: true,
          },
        ];
      }
      if (shortCode === 'multi-with-default') {
        return [
          {
            shortCode: 'multi-with-default',
            rulePriority: 1,
            action: 'require_password',
            passwordHash: rule1Hash,
            hint: 'rule-1-override',
            enabled: true,
          },
          {
            shortCode: 'multi-with-default',
            rulePriority: 2,
            action: 'bypass_link_password',
            passwordHash: null,
            hint: '',
            enabled: true,
          },
        ];
      }
      return [];
    },
    async getTurnstileConfig() {
      return { enabled: false, siteKey: '', secretKey: '' };
    },
    async getShlinkRedirectRules(shortCode) {
      if (shortCode === 'multi-only-rules' || shortCode === 'multi-with-default') {
        return [
          {
            priority: 1,
            longUrl: 'https://example.com/r1',
            conditions: [{ type: 'query-param', matchKey: 'v', matchValue: '1' }],
          },
          {
            priority: 2,
            longUrl: 'https://example.com/r2',
            conditions: [{ type: 'query-param', matchKey: 'v', matchValue: '2' }],
          },
          {
            priority: 3,
            longUrl: 'https://example.com/r3',
            conditions: [{ type: 'query-param', matchKey: 'v', matchValue: '3' }],
          },
        ];
      }
      return [];
    },
    checkLock: (ip, sc, now) => risk.checkLock(ip, sc, now),
    recordFailure: (ip, sc, now) => risk.recordFailure(ip, sc, now),
    clearLinkFailures: (ip, sc) => risk.clearLinkFailures(ip, sc),
    unlockIp: (ip) => risk.unlockIp(ip),
    async isRiskBypassed() { return false; },
    grantTempWhitelist: (ip, sc, ttl, now, remaining) => unlocks.grant(ip, sc, ttl, now, remaining),
    getActiveCaptchaUnlock: (ip, sc, now) => unlocks.getActive(ip, sc, now),
    consumeCaptchaUnlockAttempt: (ip, sc, now) => unlocks.consume(ip, sc, now),
    relockAfterUnlockExhausted: (ip, sc, now) => risk.relockAfterUnlockExhausted(ip, sc, now),
    async pruneExpiredGateRows() {},
    async close() {},
  };

  beforeAll(async () => {
    upstreamServer = http.createServer((_req, res) => {
      res.writeHead(302, { Location: 'https://target.example.com/rule-dest' });
      res.end();
    });
    await new Promise<void>((r) => upstreamServer.listen(0, '127.0.0.1', r));
    const upstreamAddr = upstreamServer.address();
    const upstreamPort = typeof upstreamAddr === 'object' && upstreamAddr ? upstreamAddr.port : 0;

    const handler = createGateHandler({
      store,
      upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
      challengeSecret: 'per-rule-secret',
    });

    gateServer = http.createServer((req, res) => {
      handler(req, res);
    });
    await new Promise<void>((r) => gateServer.listen(0, '127.0.0.1', r));
    const gateAddr = gateServer.address();
    const gatePort = typeof gateAddr === 'object' && gateAddr ? gateAddr.port : 0;
    gateUrl = `http://127.0.0.1:${gatePort}`;
  });

  afterAll(async () => {
    await new Promise<void>((r) => gateServer.close(() => r()));
    await new Promise<void>((r) => upstreamServer.close(() => r()));
  });

  it('enforces distinct passwords per rule and allows non-matching requests when no link default exists', async () => {
    // Non-matching request -> passes without password
    const noMatch = await fetch(`${gateUrl}/multi-only-rules?v=99`, { redirect: 'manual' });
    expect(noMatch.status).toBe(302);
    expect(noMatch.headers.get('cache-control')).toContain('no-store');

    // Rule #3 has no per-rule password and no link default -> passes without password
    const r3 = await fetch(`${gateUrl}/multi-only-rules?v=3`, { redirect: 'manual' });
    expect(r3.status).toBe(302);

    // Rule #1 requires pass-rule-1 (and rejects pass-rule-2)
    const r1NoPwd = await fetch(`${gateUrl}/multi-only-rules?v=1`, {
      headers: { Accept: 'text/html' },
      redirect: 'manual',
    });
    expect(r1NoPwd.status).toBe(401);
    expect(await r1NoPwd.text()).toContain('rule-1-hint');

    const r1Wrong = await fetch(`${gateUrl}/multi-only-rules?v=1&pwd=pass-rule-2`, { redirect: 'manual' });
    expect(r1Wrong.status).toBe(401);

    const r1Ok = await fetch(`${gateUrl}/multi-only-rules?v=1&pwd=pass-rule-1`, { redirect: 'manual' });
    expect(r1Ok.status).toBe(302);
    const r1Cookie = (r1Ok.headers.get('set-cookie') ?? '').split(';')[0];
    expect(r1Cookie.startsWith('shlink_gate_access=')).toBe(true);

    // Rule #1 cookie unlocks Rule #1 repeat visit...
    const r1Repeat = await fetch(`${gateUrl}/multi-only-rules?v=1`, {
      headers: { Cookie: r1Cookie },
      redirect: 'manual',
    });
    expect(r1Repeat.status).toBe(302);

    // ...but does NOT unlock Rule #2!
    const r2WithR1Cookie = await fetch(`${gateUrl}/multi-only-rules?v=2`, {
      headers: { Accept: 'application/json', Cookie: r1Cookie },
      redirect: 'manual',
    });
    expect(r2WithR1Cookie.status).toBe(401);

    // Rule #2 accepts pass-rule-2
    const r2Ok = await fetch(`${gateUrl}/multi-only-rules?v=2&pwd=pass-rule-2`, { redirect: 'manual' });
    expect(r2Ok.status).toBe(302);

    // Changing Rule #1 password invalidates Rule #1's cookie immediately
    rule1Hash = hashLinkPassword('pass-rule-1-updated');
    const r1AfterChange = await fetch(`${gateUrl}/multi-only-rules?v=1`, {
      headers: { Accept: 'application/json', Cookie: r1Cookie },
      redirect: 'manual',
    });
    expect(r1AfterChange.status).toBe(401);
    rule1Hash = hashLinkPassword('pass-rule-1');
  });

  it('supports bypass_link_password and falls back to link default when no rule overrides', async () => {
    // Rule #2 has bypass_link_password -> skips link default password
    const bypass = await fetch(`${gateUrl}/multi-with-default?v=2`, { redirect: 'manual' });
    expect(bypass.status).toBe(302);
    expect(bypass.headers.get('cache-control')).toContain('no-store');
    expect(bypass.headers.get('cache-control')).toContain('private');

    // Rule #1 overrides link default with pass-rule-1
    const r1WithDefault = await fetch(`${gateUrl}/multi-with-default?v=1&pwd=pass-link-default`, { redirect: 'manual' });
    expect(r1WithDefault.status).toBe(401);
    const r1WithOwn = await fetch(`${gateUrl}/multi-with-default?v=1&pwd=pass-rule-1`, { redirect: 'manual' });
    expect(r1WithOwn.status).toBe(302);

    // No rule matches -> falls back to link-level default password
    const fallbackNoPwd = await fetch(`${gateUrl}/multi-with-default?v=99`, {
      headers: { Accept: 'application/json' },
      redirect: 'manual',
    });
    expect(fallbackNoPwd.status).toBe(401);
    const fallbackOk = await fetch(`${gateUrl}/multi-with-default?v=99&pwd=pass-link-default`, { redirect: 'manual' });
    expect(fallbackOk.status).toBe(302);
  });
});

describe('CAPTCHA unlock attempt budget', () => {
  let upstreamServer: http.Server;
  let gateServer: http.Server;
  let gateUrl = '';
  const passwordHash = hashLinkPassword('right-pass');
  const unlocks = new MemoryCaptchaUnlocks();
  const risk = new MemoryRiskStore({
    perLinkMaxFails: 3,
    globalIpMaxFails: 50,
    lockDurationMs: 60_000,
    linkGlobalMaxFails: 100,
  });

  const store: GateDataStore = {
    async getActiveRule(shortCode) {
      if (shortCode !== 'budget-link') return null;
      return {
        shortCode,
        enabled: true,
        passwordHash,
        mode: 'always',
        conditionSource: 'none',
        matchLogic: 'all',
        conditions: [],
        shlinkRulePriority: null,
        hint: '',
      };
    },
    async getTurnstileConfig() {
      return { enabled: true, siteKey: 'site', secretKey: 'secret' };
    },
    async getShlinkRedirectRules() {
      return [];
    },
    checkLock: (ip, sc, now) => risk.checkLock(ip, sc, now),
    recordFailure: (ip, sc, now) => risk.recordFailure(ip, sc, now),
    clearLinkFailures: (ip, sc) => risk.clearLinkFailures(ip, sc),
    unlockIp: (ip) => risk.unlockIp(ip),
    grantTempWhitelist: (ip, sc, ttl, now, remaining) => unlocks.grant(ip, sc, ttl, now, remaining),
    getActiveCaptchaUnlock: (ip, sc, now) => unlocks.getActive(ip, sc, now),
    consumeCaptchaUnlockAttempt: (ip, sc, now) => unlocks.consume(ip, sc, now),
    relockAfterUnlockExhausted: (ip, sc, now) => risk.relockAfterUnlockExhausted(ip, sc, now),
    async pruneExpiredGateRows() {},
    async isRiskBypassed() {
      return false;
    },
    async close() {},
  };

  beforeAll(async () => {
    upstreamServer = http.createServer((_req, res) => {
      res.writeHead(302, { Location: 'https://target.example.com/dest' });
      res.end();
    });
    await new Promise<void>((r) => upstreamServer.listen(0, '127.0.0.1', r));
    const up = upstreamServer.address();
    const upstreamPort = typeof up === 'object' && up ? up.port : 0;
    const handler = createGateHandler({
      store,
      upstreamUrl: 'http://127.0.0.1:' + upstreamPort,
      challengeSecret: 'budget-secret',
      verifyTurnstile: async (_s, token) => token === 'ok-token',
    });
    gateServer = http.createServer((req, res) => {
      void handler(req, res);
    });
    await new Promise<void>((r) => gateServer.listen(0, '127.0.0.1', r));
    const ga = gateServer.address();
    gateUrl = 'http://127.0.0.1:' + (typeof ga === 'object' && ga ? ga.port : 0);
  });

  afterAll(async () => {
    await new Promise<void>((r) => gateServer.close(() => r()));
    await new Promise<void>((r) => upstreamServer.close(() => r()));
  });

  async function lockIp(ip: string) {
    for (let i = 0; i < 3; i++) {
      await fetch(gateUrl + '/budget-link?pwd=bad', {
        headers: { 'X-Real-IP': ip, Accept: 'application/json' },
      });
    }
    const locked = await fetch(gateUrl + '/budget-link', {
      headers: { 'X-Real-IP': ip, Accept: 'application/json' },
    });
    expect(locked.status).toBe(429);
  }

  async function solveCaptcha(ip: string) {
    const unlock = await fetch(gateUrl + '/__gate/unlock', {
      method: 'POST',
      headers: { 'X-Real-IP': ip, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'return_to=%2Fbudget-link&short_code=budget-link&cf-turnstile-response=ok-token',
      redirect: 'manual',
    });
    expect(unlock.status).toBe(303);
    return (unlock.headers.get('set-cookie') ?? '').split(';')[0];
  }

  it('allows at most 3 wrong passwords after one CAPTCHA, then 429 even if the clearance cookie is replayed', async () => {
    const ip = '198.51.100.10';
    await lockIp(ip);
    const cookie = await solveCaptcha(ip);
    expect(cookie).toContain('shlink_gate_clearance=');
    const active = await unlocks.getActive(ip, 'budget-link');
    expect(active?.remainingAttempts).toBe(3);

    const first = await fetch(gateUrl + '/budget-link?pwd=wrong-1', {
      headers: { 'X-Real-IP': ip, Accept: 'application/json', Cookie: cookie },
    });
    expect(first.status).toBe(401);
    expect((await unlocks.getActive(ip, 'budget-link'))?.remainingAttempts).toBe(2);

    const second = await fetch(gateUrl + '/budget-link?pwd=wrong-2', {
      headers: { 'X-Real-IP': ip, Accept: 'application/json', Cookie: cookie },
    });
    expect(second.status).toBe(401);

    const third = await fetch(gateUrl + '/budget-link?pwd=wrong-3', {
      headers: { 'X-Real-IP': ip, Accept: 'application/json', Cookie: cookie },
    });
    expect(third.status).toBe(429);
    expect(third.headers.get('set-cookie') ?? '').toContain('Max-Age=0');
    expect(await unlocks.getActive(ip, 'budget-link')).toBeNull();

    const replay = await fetch(gateUrl + '/budget-link?pwd=wrong-4', {
      headers: { 'X-Real-IP': ip, Accept: 'application/json', Cookie: cookie },
    });
    expect(replay.status).toBe(429);
  });

  it('accepts the correct password within the 3 attempts and issues shlink_gate_access', async () => {
    const ip = '198.51.100.11';
    await lockIp(ip);
    const cookie = await solveCaptcha(ip);
    const wrong = await fetch(gateUrl + '/budget-link?pwd=nope', {
      headers: { 'X-Real-IP': ip, Accept: 'application/json', Cookie: cookie },
    });
    expect(wrong.status).toBe(401);

    const ok = await fetch(gateUrl + '/budget-link?pwd=right-pass', {
      headers: { 'X-Real-IP': ip, Cookie: cookie },
      redirect: 'manual',
    });
    expect(ok.status).toBe(302);
    expect(ok.headers.get('set-cookie') ?? '').toContain('shlink_gate_access=');
  });

  it('does not let concurrent wrong passwords exceed the 3-attempt cap', async () => {
    const ip = '198.51.100.12';
    await lockIp(ip);
    const cookie = await solveCaptcha(ip);
    const results = await Promise.all(
      Array.from({ length: 8 }, (_, i) =>
        fetch(gateUrl + '/budget-link?pwd=race-' + i, {
          headers: { 'X-Real-IP': ip, Accept: 'application/json', Cookie: cookie },
        }),
      ),
    );
    const statuses = results.map((r) => r.status);
    const rejected = statuses.filter((s) => s === 401).length;
    expect(rejected).toBeLessThanOrEqual(2);
    expect(statuses.filter((s) => s === 429).length).toBeGreaterThanOrEqual(6);
    expect(await unlocks.getActive(ip, 'budget-link')).toBeNull();

    const replay = await fetch(gateUrl + '/budget-link?pwd=after-race', {
      headers: { 'X-Real-IP': ip, Accept: 'application/json', Cookie: cookie },
    });
    expect(replay.status).toBe(429);
  });

  it('does not let a clearance cookie alone bypass a lockout', async () => {
    const ip = '198.51.100.13';
    await lockIp(ip);
    const cookie = await solveCaptcha(ip);
    unlocks.rows.clear();
    const replay = await fetch(gateUrl + '/budget-link', {
      headers: { 'X-Real-IP': ip, Accept: 'application/json', Cookie: cookie },
    });
    expect(replay.status).toBe(429);
  });
});
