import { Pool } from 'pg';
import type {
  ConditionSource,
  GateCondition,
  GateMode,
  LinkPasswordRuleConfig,
  MatchLogic,
  ShlinkRuleLike,
} from './conditions.js';
import type { FailureRecordResult, LockStatus, RiskConfig, RiskStore } from './risk.js';
import { DEFAULT_RISK_CONFIG, globalScopeKey, linkScopeKey } from './risk.js';

export type TurnstileConfig = {
  enabled: boolean;
  siteKey: string;
  secretKey: string;
};

export interface GateDataStore extends RiskStore {
  getActiveRule(shortCode: string): Promise<LinkPasswordRuleConfig | null>;
  getTurnstileConfig(): Promise<TurnstileConfig>;
  getShlinkRedirectRules(shortCode: string): Promise<ShlinkRuleLike[]>;
  close(): Promise<void>;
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
    });
    this.#shlinkUpstreamUrl = opts.shlinkUpstreamUrl.replace(/\/+$/, '');
    this.#riskConfig = opts.riskConfig ?? DEFAULT_RISK_CONFIG;
  }

  async close(): Promise<void> {
    await this.#pool.end();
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
    const res = await this.#pool.query<{ locked_until: string | Date | null }>(
      `SELECT locked_until FROM link_gate_risk_state
       WHERE scope_key = ANY($1) AND locked_until > $2
       ORDER BY locked_until DESC LIMIT 1`,
      [[linkScopeKey(clientIp, shortCode), globalScopeKey(clientIp)], now],
    );
    const lockedUntil = res.rows[0]?.locked_until ? new Date(res.rows[0].locked_until) : null;
    if (lockedUntil && lockedUntil.getTime() > now.getTime()) {
      return {
        locked: true,
        retryAfterSeconds: Math.max(1, Math.ceil((lockedUntil.getTime() - now.getTime()) / 1000)),
        lockedUntil,
      };
    }
    return { locked: false, retryAfterSeconds: 0, lockedUntil: null };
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
    const [perLink, global] = await Promise.all([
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
    ]);

    const lockedUntil =
      perLink.lockedUntil && global.lockedUntil
        ? perLink.lockedUntil.getTime() >= global.lockedUntil.getTime()
          ? perLink.lockedUntil
          : global.lockedUntil
        : perLink.lockedUntil ?? global.lockedUntil;

    if (lockedUntil && lockedUntil.getTime() > now.getTime()) {
      return {
        locked: true,
        retryAfterSeconds: Math.max(1, Math.ceil((lockedUntil.getTime() - now.getTime()) / 1000)),
        remainingAttempts: 0,
      };
    }

    const remainingPerLink = Math.max(0, this.#riskConfig.perLinkMaxFails - perLink.failCount);
    const remainingGlobal = Math.max(0, this.#riskConfig.globalIpMaxFails - global.failCount);
    return {
      locked: false,
      retryAfterSeconds: 0,
      remainingAttempts: Math.min(remainingPerLink, remainingGlobal),
    };
  }

  async clearLinkFailures(clientIp: string, shortCode: string): Promise<void> {
    await this.#pool.query(`DELETE FROM link_gate_risk_state WHERE scope_key = $1`, [
      linkScopeKey(clientIp, shortCode),
    ]);
  }

  async unlockIp(clientIp: string): Promise<number> {
    const res = await this.#pool.query(`DELETE FROM link_gate_risk_state WHERE client_ip = $1`, [clientIp]);
    return res.rowCount ?? 0;
  }
}
