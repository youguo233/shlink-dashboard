import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { matchIpPattern } from '../../gate/conditions';
import type { GateDataStore } from '../../gate/db';
import { bypassTokenMatches, hashBypassToken } from '../../gate/db';
import { createGateHandler } from '../../gate/index';
import { hashLinkPassword } from '../../gate/password';
import { MemoryRiskStore } from '../../gate/risk';

type TempEntry = { ip: string; shortCode: string | null; expiresAt: number };

describe('CAPTCHA temp IP whitelist and admin risk whitelist', () => {
  let upstreamServer: http.Server;
  let gateServer: http.Server;
  let gateUrl = '';
  const passwordHash = hashLinkPassword('right-pass');
  const bypassToken = 'backend-bypass-token-value';
  const cidrs = ['203.0.113.0/24'];
  const tokenHashes = [hashBypassToken(bypassToken)];
  const temps: TempEntry[] = [];

  const risk = new MemoryRiskStore({
    perLinkMaxFails: 3,
    globalIpMaxFails: 50,
    lockDurationMs: 60_000,
    linkGlobalMaxFails: 4,
  });

  const store: GateDataStore = {
    async getActiveRule(shortCode) {
      if (shortCode !== 'wl-link') return null;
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
    async grantTempWhitelist(clientIp, shortCode, ttlMs, now = new Date()) {
      temps.push({ ip: clientIp, shortCode, expiresAt: now.getTime() + ttlMs });
    },
    async isRiskBypassed(clientIp, shortCode, token) {
      const now = Date.now();
      if (
        temps.some(
          (t) =>
            t.ip === clientIp &&
            t.expiresAt > now &&
            (t.shortCode === null || t.shortCode === shortCode),
        )
      ) {
        return true;
      }
      if (cidrs.some((cidr) => matchIpPattern(clientIp, cidr))) return true;
      if (token && tokenHashes.some((h) => bypassTokenMatches(token, h))) return true;
      return false;
    },
    async close() {},
  };

  beforeAll(async () => {
    upstreamServer = http.createServer((req, res) => {
      if (req.headers['x-gate-bypass-token']) {
        res.writeHead(500);
        res.end('bypass header leaked');
        return;
      }
      res.writeHead(302, { Location: 'https://target.example.com/dest' });
      res.end();
    });
    await new Promise<void>((r) => upstreamServer.listen(0, '127.0.0.1', r));
    const up = upstreamServer.address();
    const upstreamPort = typeof up === 'object' && up ? up.port : 0;
    const handler = createGateHandler({
      store,
      upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
      challengeSecret: 'wl-secret',
      verifyTurnstile: async (_s, token) => token === 'ok-token',
    });
    gateServer = http.createServer((req, res) => {
      handler(req, res);
    });
    await new Promise<void>((r) => gateServer.listen(0, '127.0.0.1', r));
    const ga = gateServer.address();
    gateUrl = `http://127.0.0.1:${typeof ga === 'object' && ga ? ga.port : 0}`;
  });

  afterAll(async () => {
    await new Promise<void>((r) => gateServer.close(() => r()));
    await new Promise<void>((r) => upstreamServer.close(() => r()));
  });

  it('lets the same IP continue without a cookie after CAPTCHA, while other IPs stay link-locked', async () => {
    for (let i = 1; i <= 4; i++) {
      await fetch(`${gateUrl}/wl-link?pwd=bad`, {
        headers: { 'X-Real-IP': `198.51.100.${i}`, Accept: 'application/json' },
      });
    }
    const locked = await fetch(`${gateUrl}/wl-link`, {
      headers: { 'X-Real-IP': '198.51.100.50', Accept: 'application/json' },
    });
    expect(locked.status).toBe(429);
    expect(((await locked.json()) as { error: string }).error).toBe('link_rate_limited');

    const humanIp = '198.51.100.60';
    const unlock = await fetch(`${gateUrl}/__gate/unlock`, {
      method: 'POST',
      headers: { 'X-Real-IP': humanIp, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'return_to=%2Fwl-link&short_code=wl-link&cf-turnstile-response=ok-token',
      redirect: 'manual',
    });
    expect(unlock.status).toBe(303);
    expect(unlock.headers.get('set-cookie') ?? '').toContain('shlink_gate_clearance=');

    // curl from the same IP, no cookie
    const sameIp = await fetch(`${gateUrl}/wl-link`, {
      headers: { 'X-Real-IP': humanIp, Accept: 'application/json' },
    });
    expect(sameIp.status).toBe(401);
    expect(((await sameIp.json()) as { error: string }).error).toBe('password_required');

    const sameIpOk = await fetch(`${gateUrl}/wl-link`, {
      headers: { 'X-Real-IP': humanIp, 'X-Link-Password': 'right-pass' },
      redirect: 'manual',
    });
    expect(sameIpOk.status).toBe(302);

    const other = await fetch(`${gateUrl}/wl-link`, {
      headers: { 'X-Real-IP': '198.51.100.61', Accept: 'application/json' },
    });
    expect(other.status).toBe(429);
    expect((await risk.checkLock('198.51.100.61', 'wl-link')).linkLocked).toBe(true);
  });

  it('lets whitelisted CIDR and bypass token skip lockouts but still require the password', async () => {
    const cidrIp = '203.0.113.9';
    const cidrNoPwd = await fetch(`${gateUrl}/wl-link`, {
      headers: { 'X-Real-IP': cidrIp, Accept: 'application/json' },
    });
    expect(cidrNoPwd.status).toBe(401);

    const cidrWrong = await fetch(`${gateUrl}/wl-link?pwd=wrong`, {
      headers: { 'X-Real-IP': cidrIp, Accept: 'application/json' },
    });
    expect(cidrWrong.status).toBe(401);
    expect(((await cidrWrong.json()) as { error: string }).error).toBe('invalid_password');

    const cidrOk = await fetch(`${gateUrl}/wl-link`, {
      headers: { 'X-Real-IP': cidrIp, 'X-Link-Password': 'right-pass' },
      redirect: 'manual',
    });
    expect(cidrOk.status).toBe(302);

    const tokenNoPwd = await fetch(`${gateUrl}/wl-link`, {
      headers: { 'X-Real-IP': '192.0.2.8', Accept: 'application/json', 'X-Gate-Bypass-Token': bypassToken },
    });
    expect(tokenNoPwd.status).toBe(401);

    const tokenOk = await fetch(`${gateUrl}/wl-link`, {
      headers: {
        'X-Real-IP': '192.0.2.8',
        'X-Gate-Bypass-Token': bypassToken,
        'X-Link-Password': 'right-pass',
      },
      redirect: 'manual',
    });
    expect(tokenOk.status).toBe(302);

    const badToken = await fetch(`${gateUrl}/wl-link`, {
      headers: { 'X-Real-IP': '192.0.2.9', Accept: 'application/json', 'X-Gate-Bypass-Token': 'nope' },
    });
    expect(badToken.status).toBe(429);
  });
});
