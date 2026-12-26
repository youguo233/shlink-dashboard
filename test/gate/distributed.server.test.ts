import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { GateDataStore, TurnstileConfig } from '../../gate/db';
import { createGateHandler } from '../../gate/index';
import { hashLinkPassword } from '../../gate/password';
import { LINK_GLOBAL_CLIENT_IP, MemoryRiskStore } from '../../gate/risk';
import { MemoryCaptchaUnlocks } from './memory-unlocks';

describe('distributed short-link brute-force protection', () => {
  let upstreamServer: http.Server;
  let gateServer: http.Server;
  let gateUrl = '';
  const secretHash = hashLinkPassword('right-pass');
  const turnstileConfig: TurnstileConfig = { enabled: true, siteKey: 'site-dist', secretKey: 'sec-dist' };

  const unlocks = new MemoryCaptchaUnlocks();
  const risk = new MemoryRiskStore({
    perLinkMaxFails: 5,
    perLinkWindowMs: 60_000,
    globalIpMaxFails: 50,
    globalIpWindowMs: 60_000,
    lockDurationMs: 60_000,
    linkGlobalMaxFails: 6,
    linkGlobalWindowMs: 60_000,
  });

  const store: GateDataStore = {
    async getActiveRule(shortCode) {
      if (shortCode === 'dist-link' || shortCode === 'admin-link') {
        return {
          shortCode,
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
    upstreamServer = http.createServer((_req, res) => {
      res.writeHead(302, { Location: 'https://target.example.com/dest' });
      res.end();
    });
    await new Promise<void>((r) => upstreamServer.listen(0, '127.0.0.1', r));
    const upstreamAddr = upstreamServer.address();
    const upstreamPort = typeof upstreamAddr === 'object' && upstreamAddr ? upstreamAddr.port : 0;

    const handler = createGateHandler({
      store,
      upstreamUrl: `http://127.0.0.1:${upstreamPort}`,
      challengeSecret: 'dist-secret',
      verifyTurnstile: async (_s, token) => token === 'ok-token',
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

  async function wrong(ip: string, code = 'dist-link') {
    return fetch(`${gateUrl}/${code}?pwd=nope`, {
      headers: { 'X-Real-IP': ip, Accept: 'application/json' },
      redirect: 'manual',
    });
  }

  it('locks the short link after failures from many distinct IPs', async () => {
    const statuses: number[] = [];
    for (let i = 1; i <= 6; i++) {
      const res = await wrong(`198.51.100.${i}`);
      statuses.push(res.status);
    }
    expect(statuses.slice(0, 5)).toEqual([401, 401, 401, 401, 401]);
    expect(statuses[5]).toBe(429);
    const body = (await (await wrong('198.51.100.99')).json()) as {
      error: string;
      unlock_url: string;
    };
    // 7th distinct IP is also blocked by the link-level lock
    expect(body.error).toBe('link_rate_limited');
    expect(body.unlock_url).toContain('short_code=dist-link');

    const browser = await fetch(`${gateUrl}/dist-link`, {
      headers: { 'X-Real-IP': '198.51.100.77', Accept: 'text/html' },
      redirect: 'manual',
    });
    expect(browser.status).toBe(429);
    expect(await browser.text()).toContain('short_code=dist-link');
  });

  it('grants a per-visitor clearance cookie without unlocking the link for other IPs', async () => {
    const verifiedIp = '203.0.113.10';
    const unlock = await fetch(`${gateUrl}/__gate/unlock`, {
      method: 'POST',
      headers: {
        'X-Real-IP': verifiedIp,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: 'return_to=%2Fdist-link&short_code=dist-link&cf-turnstile-response=ok-token',
      redirect: 'manual',
    });
    expect(unlock.status).toBe(303);
    const setCookie = unlock.headers.get('set-cookie') ?? '';
    expect(setCookie).toContain('shlink_gate_clearance=');
    expect(setCookie).toContain('HttpOnly');
    expect(setCookie).toContain('Secure');
    expect(setCookie).toContain('SameSite=Lax');
    const cookie = setCookie.split(';')[0];

    const allowed = await fetch(`${gateUrl}/dist-link`, {
      headers: { 'X-Real-IP': verifiedIp, Accept: 'text/html', Cookie: cookie },
      redirect: 'manual',
    });
    expect(allowed.status).toBe(401);
    expect(await allowed.text()).toContain('请输入访问密码');

    const okPwd = await fetch(`${gateUrl}/dist-link?pwd=right-pass`, {
      headers: { 'X-Real-IP': verifiedIp, Cookie: cookie },
      redirect: 'manual',
    });
    expect(okPwd.status).toBe(302);

    // Same cookie must not work for a different IP
    const stolen = await fetch(`${gateUrl}/dist-link`, {
      headers: { 'X-Real-IP': '203.0.113.11', Accept: 'application/json', Cookie: cookie },
      redirect: 'manual',
    });
    expect(stolen.status).toBe(429);
    expect(((await stolen.json()) as { error: string }).error).toBe('link_rate_limited');

    const other = await fetch(`${gateUrl}/dist-link`, {
      headers: { 'X-Real-IP': '203.0.113.12', Accept: 'application/json' },
      redirect: 'manual',
    });
    expect(other.status).toBe(429);

    const stillLocked = await risk.checkLock('203.0.113.12', 'dist-link');
    expect(stillLocked.linkLocked).toBe(true);
  });

  it('lets an admin clear the link-level lock immediately', async () => {
    expect(LINK_GLOBAL_CLIENT_IP).toBe('__all__');
    // Simulate admin clear by deleting the sentinel scope through unlock of that short code.
    // Memory store has no dedicated admin method; delete via a direct failure-state reset helper.
    const before = await risk.checkLock('203.0.113.20', 'dist-link');
    expect(before.linkLocked).toBe(true);

    await risk.clearLinkLevelLock('dist-link');

    const after = await risk.checkLock('203.0.113.20', 'dist-link');
    expect(after.linkLocked).toBe(false);
    const open = await fetch(`${gateUrl}/dist-link`, {
      headers: { 'X-Real-IP': '203.0.113.20', Accept: 'application/json' },
      redirect: 'manual',
    });
    expect(open.status).toBe(401);
  });
});
