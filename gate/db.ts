import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { Pool } from 'pg';
import { matchIpPattern } from './conditions.js';
import type {
  ConditionSource,
  GateCondition,
  GateMode,
  LinkPasswordRuleConfig,
  MatchLogic,
  ShlinkRuleLike,
} from './conditions.js';
import type { FailureRecordResult, LockStatus, RiskConfig, RiskStore } from './risk.js';
import {
  DEFAULT_RISK_CONFIG,
  LINK_GLOBAL_CLIENT_IP,
  buildFailureResult,
  buildLockStatus,
  globalScopeKey,
  linkGlobalScopeKey,
  linkScopeKey,
} from './risk.js';

export type RedirectRulePasswordConfig = {
  shortCode: string;
  rulePriority: number;
  action: 'require_password' | 'bypass_link_password';
  passwordHash: string | null;
  hint: string;
  enabled: boolean;
};

export type TurnstileConfig = {
  enabled: boolean;
  siteKey: string;
  secretKey: string;
};

export interface GateDataStore extends RiskStore {
  getActiveRule(shortCode: string): Promise<LinkPasswordRuleConfig | null>;
  getRedirectRulePasswords?(shortCode: string): Promise<RedirectRulePasswordConfig[]>;
  getTurnstileConfig(): Promise<TurnstileConfig>;
  getShlinkRedirectRules(shortCode: string): Promise<ShlinkRuleLike[]>;
  /** True when an admin IP whitelist or bypass token may skip rate-limit blocking. Not CAPTCHA unlocks. */
  isRiskBypassed(clientIp: string, shortCode: string, bypassToken: string | null): Promise<boolean>;
  grantTempWhitelist(
    clientIp: string,
    shortCode: string | null,
    ttlMs: number,
    now?: Date,
    remainingAttempts?: number,
  ): Promise<void>;
  /** Active CAPTCHA unlock, only if the Postgres row is unexpired and remaining_attempts > 0. */
  getActiveCaptchaUnlock(clientIp: string, shortCode: string, now?: Date): Promise<{ remainingAttempts: number } | null>;
  /**
   * Atomically consume one wrong-password attempt from an active CAPTCHA unlock.
   * Returns remaining attempts after the decrement, or null if no budget was available.
   * Deletes the row when remaining reaches 0.
   */
  consumeCaptchaUnlockAttempt(clientIp: string, shortCode: string, now?: Date): Promise<number | null>;
  /** Ensure this IP is locked for this short code after a CAPTCHA attempt budget is exhausted. */
  relockAfterUnlockExhausted(clientIp: string, shortCode: string, now?: Date): Promise<void>;
  /** Delete expired CAPTCHA unlock rows and stale unlocked risk rows. */
  pruneExpiredGateRows(now?: Date): Promise<void>;
  close(): Promise<void>;
}

export function hashBypassToken(token: string): string {
  return createHash('sha256').update(token, 'utf8').digest('hex');
}

export function bypassTokenMatches(token: string, storedHash: string): boolean {
  const actual = Buffer.from(hashBypassToken(token), 'hex');
  const expected = Buffer.from(storedHash, 'hex');
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function tempWhitelistScopeKey(clientIp: string, shortCode: string | null): string {
  return shortCode ? `temp:${clientIp}:${shortCode}` : `temp:${clientIp}:*`;
}

type ShlinkRulesCacheEntry = {
  rules: ShlinkRuleLike[];
  expiresAt: number;
};

export class PgGateDataStore implements GateDataStore {
  readonly #pool: Pool;
  readonly #riskConfig: RiskConfig;
  readonly #shlinkUpstreamUrl: string;
  readonly #shlinkRulesCache = new Map<string, ShlinkRulesCacheEntry>();
  #cachedApiKey: { value: string | null; expiresAt: number } | null = null;

  constructor(opts: {
    host: string;
    port: number;
    database: string;
    user: string;
    password: string;
    ssl?: boolean;
    shlinkUpstreamUrl: string;
    riskConfig?: RiskConfig;
  }) {
    this.#pool = new Pool({
      host: opts.host,
      port: opts.port,
      database: opts.database,
      user: opts.user,
      password: opts.password,
      ssl: opts.ssl ? { rejectUnauthorized: false } : undefined,
      max: 5,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 3_000,
      statement_timeout: 3_000,
    });
    this.#shlinkUpstreamUrl = opts.shlinkUpstreamUrl.replace(/\/+$/, '');
    this.#riskConfig = { ...DEFAULT_RISK_CONFIG, ...opts.riskConfig };
  }

  async close(): Promise<void> {
    await this.#pool.end();
  }

  async grantTempWhitelist(
    clientIp: string,
    shortCode: string | null,
    ttlMs: number,
    now: Date = new Date(),
    remainingAttempts = 3,
  ): Promise<void> {
    const expires = new Date(now.getTime() + ttlMs);
    const unlockId = randomUUID();
    const budget = Math.max(1, Math.floor(remainingAttempts));
    await this.#pool.query(
      `INSERT INTO link_gate_temp_whitelist
         (scope_key, client_ip, short_code, expires_at, created_at, remaining_attempts, unlock_id)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (scope_key) DO UPDATE SET
         expires_at = EXCLUDED.expires_at,
         created_at = EXCLUDED.created_at,
         remaining_attempts = EXCLUDED.remaining_attempts,
         unlock_id = EXCLUDED.unlock_id`,
      [tempWhitelistScopeKey(clientIp, shortCode), clientIp, shortCode, expires, now, budget, unlockId],
    );
  }

  async getActiveCaptchaUnlock(
    clientIp: string,
    shortCode: string,
    now: Date = new Date(),
  ): Promise<{ remainingAttempts: number } | null> {
    const res = await this.#pool.query<{ remaining_attempts: number }>(
      `SELECT remaining_attempts FROM link_gate_temp_whitelist
       WHERE scope_key = ANY($1) AND expires_at > $2 AND remaining_attempts > 0
       ORDER BY CASE WHEN short_code IS NULL THEN 1 ELSE 0 END
       LIMIT 1`,
      [[tempWhitelistScopeKey(clientIp, shortCode), tempWhitelistScopeKey(clientIp, null)], now],
    );
    const row = res.rows[0];
    if (!row) return null;
    return { remainingAttempts: Number(row.remaining_attempts) };
  }

  async consumeCaptchaUnlockAttempt(
    clientIp: string,
    shortCode: string,
    now: Date = new Date(),
  ): Promise<number | null> {
    const client = await this.#pool.connect();
    try {
      await client.query('BEGIN');
      const picked = await client.query<{ scope_key: string }>(
        `SELECT scope_key FROM link_gate_temp_whitelist
         WHERE scope_key = ANY($1) AND expires_at > $2 AND remaining_attempts > 0
         ORDER BY CASE WHEN short_code IS NULL THEN 1 ELSE 0 END
         LIMIT 1
         FOR UPDATE`,
        [[tempWhitelistScopeKey(clientIp, shortCode), tempWhitelistScopeKey(clientIp, null)], now],
      );
      const scope = picked.rows[0]?.scope_key;
      if (!scope) {
        await client.query('COMMIT');
        return null;
      }
      const updated = await client.query<{ remaining_attempts: number }>(
        `UPDATE link_gate_temp_whitelist
         SET remaining_attempts = GREATEST(0, remaining_attempts - 1)
         WHERE scope_key = $1
         RETURNING remaining_attempts`,
        [scope],
      );
      const remaining = Number(updated.rows[0]?.remaining_attempts ?? 0);
      if (remaining <= 0) {
        await client.query(`DELETE FROM link_gate_temp_whitelist WHERE scope_key = $1`, [scope]);
      }
      await client.query('COMMIT');
      return remaining;
    } catch (err) {
      await client.query('ROLLBACK');
      throw err;
    } finally {
      client.release();
    }
  }

  async relockAfterUnlockExhausted(clientIp: string, shortCode: string, now: Date = new Date()): Promise<void> {
    const lockedUntil = new Date(now.getTime() + this.#riskConfig.lockDurationMs);
    await this.#pool.query(
      `INSERT INTO link_gate_risk_state
         (scope_key, client_ip, short_code, fail_count, window_started_at, locked_until, updated_at)
       VALUES ($1, $2, $3, $4, $5, $6, $5)
       ON CONFLICT (scope_key) DO UPDATE SET
         locked_until = GREATEST(COALESCE(link_gate_risk_state.locked_until, EXCLUDED.locked_until), EXCLUDED.locked_until),
         updated_at = EXCLUDED.updated_at`,
      [
        linkScopeKey(clientIp, shortCode),
        clientIp,
        shortCode,
        this.#riskConfig.perLinkMaxFails,
        now,
        lockedUntil,
      ],
    );
  }

  async pruneExpiredGateRows(now: Date = new Date()): Promise<void> {
    await this.#pool.query(`DELETE FROM link_gate_temp_whitelist WHERE expires_at <= $1 OR remaining_attempts <= 0`, [now]);
    const staleBefore = new Date(now.getTime() - 24 * 60 * 60 * 1000);
    await this.#pool.query(
      `DELETE FROM link_gate_risk_state
       WHERE updated_at < $1
         AND (locked_until IS NULL OR locked_until <= $2)`,
      [staleBefore, now],
    );
  }

  async isRiskBypassed(clientIp: string, shortCode: string, bypassToken: string | null): Promise<boolean> {
    const cidrs = await this.#pool.query<{ cidr: string }>(`SELECT cidr FROM link_gate_ip_whitelist`);
    if (cidrs.rows.some((row) => matchIpPattern(clientIp, row.cidr))) return true;

    const token = bypassToken?.trim() ?? '';
    if (!token) return false;
    const tokens = await this.#pool.query<{ token_hash: string }>(`SELECT token_hash FROM link_gate_bypass_tokens`);
    return tokens.rows.some((row) => bypassTokenMatches(token, row.token_hash));
  }

  async getActiveRule(shortCode: string): Promise<LinkPasswordRuleConfig | null> {
    const res = await this.#pool.query<{
      short_code: string;
      enabled: boolean;
      password_hash: string;
      mode: string;
      condition_source: string;
      match_logic: string;
      conditions_json: string;
      shlink_rule_priority: number | null;
      hint: string;
    }>(
      `SELECT short_code, enabled, password_hash, mode, condition_source, match_logic, conditions_json, shlink_rule_priority, hint
       FROM link_password_rules
       WHERE short_code = $1 AND enabled = true
       LIMIT 1`,
      [shortCode],
    );
    const row = res.rows[0];
    if (!row) return null;

    let conditions: GateCondition[] = [];
    try {
      const parsed = JSON.parse(row.conditions_json || '[]');
      if (Array.isArray(parsed)) {
        conditions = parsed;
      }
    } catch {
      conditions = [];
    }

    return {
      shortCode: row.short_code,
      enabled: Boolean(row.enabled),
      passwordHash: row.password_hash,
      mode: (row.mode || 'always') as GateMode,
      conditionSource: (row.condition_source || 'none') as ConditionSource,
      matchLogic: (row.match_logic || 'all') as MatchLogic,
      conditions,
      shlinkRulePriority: row.shlink_rule_priority === null ? null : Number(row.shlink_rule_priority),
      hint: row.hint || '',
    };
  }

  async getRedirectRulePasswords(shortCode: string): Promise<RedirectRulePasswordConfig[]> {
    const res = await this.#pool.query<{
      short_code: string;
      rule_priority: number;
      action: string;
      password_hash: string | null;
      hint: string | null;
      enabled: boolean;
    }>(
      `SELECT short_code, rule_priority, action, password_hash, hint, enabled
       FROM link_redirect_rule_passwords
       WHERE short_code = $1 AND enabled = true
       ORDER BY rule_priority ASC`,
      [shortCode],
    );
    return res.rows.map((row) => ({
      shortCode: row.short_code,
      rulePriority: Number(row.rule_priority),
      action: row.action === 'bypass_link_password' ? 'bypass_link_password' : 'require_password',
      passwordHash: row.password_hash ?? null,
      hint: row.hint ?? '',
      enabled: Boolean(row.enabled),
    }));
  }

  async getTurnstileConfig(): Promise<TurnstileConfig> {
    const res = await this.#pool.query<{ enabled: boolean; site_key: string; secret_key: string }>(
      `SELECT enabled, site_key, secret_key FROM turnstile_settings WHERE id = 1 LIMIT 1`,
    );
    const row = res.rows[0];
    if (!row) {
      return { enabled: false, siteKey: '', secretKey: '' };
    }
    return {
      enabled: Boolean(row.enabled) && Boolean(row.site_key) && Boolean(row.secret_key),
      siteKey: row.site_key || '',
      secretKey: row.secret_key || '',
    };
  }

  async #getShlinkApiKey(): Promise<string | null> {
    if (process.env.SHLINK_GATE_API_KEY) {
      return process.env.SHLINK_GATE_API_KEY;
    }
    const now = Date.now();
    if (this.#cachedApiKey && this.#cachedApiKey.expiresAt > now) {
      return this.#cachedApiKey.value;
    }
    try {
      const res = await this.#pool.query(`SELECT api_key FROM servers ORDER BY id ASC LIMIT 1`);
      const apiKey = (res.rows[0]?.api_key as string | undefined) ?? null;
      this.#cachedApiKey = { value: apiKey, expiresAt: now + 60_000 };
      return apiKey;
    } catch {
      return null;
    }
  }

  async getShlinkRedirectRules(shortCode: string): Promise<ShlinkRuleLike[]> {
    const now = Date.now();
    const cached = this.#shlinkRulesCache.get(shortCode);
    if (cached && cached.expiresAt > now) {
      return cached.rules;
    }

    const apiKey = await this.#getShlinkApiKey();
    if (!apiKey) return [];

    try {
      const url = `${this.#shlinkUpstreamUrl}/rest/v3/short-urls/${encodeURIComponent(shortCode)}/redirect-rules`;
      const resp = await fetch(url, {
        headers: { 'X-Api-Key': apiKey, Accept: 'application/json' },
        signal: AbortSignal.timeout(3000),
      });
      if (!resp.ok) {
        return [];
      }
      const data = (await resp.json()) as { redirectRules?: ShlinkRuleLike[] };
      const rules = Array.isArray(data.redirectRules) ? data.redirectRules : [];
      this.#shlinkRulesCache.set(shortCode, { rules, expiresAt: now + 15_000 });
      return rules;
    } catch {
      return [];
    }
  }

  async checkLock(clientIp: string, shortCode: string, now: Date = new Date()): Promise<LockStatus> {
    const res = await this.#pool.query<{ scope_key: string; locked_until: string | Date | null }>(
      `SELECT scope_key, locked_until FROM link_gate_risk_state
       WHERE scope_key = ANY($1) AND locked_until > $2`,
      [[linkScopeKey(clientIp, shortCode), globalScopeKey(clientIp), linkGlobalScopeKey(shortCode)], now],
    );
    let ipUntil: Date | null = null;
    let linkUntil: Date | null = null;
    const linkKey = linkGlobalScopeKey(shortCode);
    for (const row of res.rows) {
      if (!row.locked_until) continue;
      const until = new Date(row.locked_until);
      if (row.scope_key === linkKey) {
        if (!linkUntil || until.getTime() > linkUntil.getTime()) linkUntil = until;
      } else if (!ipUntil || until.getTime() > ipUntil.getTime()) {
        ipUntil = until;
      }
    }
    return buildLockStatus(ipUntil, linkUntil, now);
  }

  async #bumpScope(
    scopeKey: string,
    clientIp: string,
    shortCode: string | null,
    maxFails: number,
    windowMs: number,
    now: Date,
  ): Promise<{ failCount: number; lockedUntil: Date | null }> {
    const windowCutoff = new Date(now.getTime() - windowMs);
    const lockUntilCandidate = new Date(now.getTime() + this.#riskConfig.lockDurationMs);

    const res = await this.#pool.query<{ fail_count: number | string; locked_until: string | Date | null }>(
      `INSERT INTO link_gate_risk_state (scope_key, client_ip, short_code, fail_count, window_started_at, locked_until, updated_at)
       VALUES ($1, $2, $3, 1, $4, CASE WHEN 1 >= $5 THEN $6::timestamp ELSE NULL END, $4)
       ON CONFLICT (scope_key) DO UPDATE SET
         fail_count = CASE
           WHEN link_gate_risk_state.window_started_at < $7 THEN 1
           ELSE link_gate_risk_state.fail_count + 1
         END,
         window_started_at = CASE
           WHEN link_gate_risk_state.window_started_at < $7 THEN $4
           ELSE link_gate_risk_state.window_started_at
         END,
         locked_until = CASE
           WHEN (CASE WHEN link_gate_risk_state.window_started_at < $7 THEN 1 ELSE link_gate_risk_state.fail_count + 1 END) >= $5
             THEN $6::timestamp
           ELSE link_gate_risk_state.locked_until
         END,
         updated_at = $4
       RETURNING fail_count, locked_until`,
      [scopeKey, clientIp, shortCode, now, maxFails, lockUntilCandidate, windowCutoff],
    );

    const row = res.rows[0];
    return {
      failCount: Number(row.fail_count),
      lockedUntil: row.locked_until ? new Date(row.locked_until) : null,
    };
  }

  async recordFailure(clientIp: string, shortCode: string, now: Date = new Date()): Promise<FailureRecordResult> {
    const [perLink, global, linkGlobal] = await Promise.all([
      this.#bumpScope(
        linkScopeKey(clientIp, shortCode),
        clientIp,
        shortCode,
        this.#riskConfig.perLinkMaxFails,
        this.#riskConfig.perLinkWindowMs,
        now,
      ),
      this.#bumpScope(
        globalScopeKey(clientIp),
        clientIp,
        null,
        this.#riskConfig.globalIpMaxFails,
        this.#riskConfig.globalIpWindowMs,
        now,
      ),
      this.#bumpScope(
        linkGlobalScopeKey(shortCode),
        LINK_GLOBAL_CLIENT_IP,
        shortCode,
        this.#riskConfig.linkGlobalMaxFails,
        this.#riskConfig.linkGlobalWindowMs,
        now,
      ),
    ]);

    return buildFailureResult({ perLink, global, linkGlobal }, this.#riskConfig, now);
  }

  async clearLinkFailures(clientIp: string, shortCode: string): Promise<void> {
    await this.#pool.query(`DELETE FROM link_gate_risk_state WHERE scope_key = $1`, [
      linkScopeKey(clientIp, shortCode),
    ]);
  }

  async unlockIp(clientIp: string): Promise<number> {
    if (clientIp === LINK_GLOBAL_CLIENT_IP) {
      return 0;
    }
    const res = await this.#pool.query(
      `DELETE FROM link_gate_risk_state WHERE client_ip = $1 AND client_ip <> $2`,
      [clientIp, LINK_GLOBAL_CLIENT_IP],
    );
    return res.rowCount ?? 0;
  }
}
