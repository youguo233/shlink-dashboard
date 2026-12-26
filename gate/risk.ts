export type RiskConfig = {
  perLinkMaxFails: number;
  perLinkWindowMs: number;
  globalIpMaxFails: number;
  globalIpWindowMs: number;
  lockDurationMs: number;
  /** Failures against one short code across all IPs before link-level protection. */
  linkGlobalMaxFails: number;
  linkGlobalWindowMs: number;
};

export const DEFAULT_RISK_CONFIG: RiskConfig = {
  perLinkMaxFails: Number(process.env.SHLINK_GATE_PER_LINK_MAX_FAILS ?? '5'),
  perLinkWindowMs: Number(process.env.SHLINK_GATE_WINDOW_MS ?? String(10 * 60 * 1000)),
  globalIpMaxFails: Number(process.env.SHLINK_GATE_GLOBAL_IP_MAX_FAILS ?? '15'),
  globalIpWindowMs: Number(process.env.SHLINK_GATE_WINDOW_MS ?? String(10 * 60 * 1000)),
  lockDurationMs: Number(
    process.env.SHLINK_GATE_LOCK_MS ?? process.env.SHLINK_GATE_LOCK_DURATION_MS ?? String(15 * 60 * 1000),
  ),
  linkGlobalMaxFails: Number(process.env.SHLINK_GATE_LINK_MAX_FAILURES ?? '20'),
  linkGlobalWindowMs: Number(process.env.SHLINK_GATE_WINDOW_MS ?? String(10 * 60 * 1000)),
};

export type LockStatus = {
  locked: boolean;
  retryAfterSeconds: number;
  lockedUntil: Date | null;
  /** This IP is locked for this short code, or globally across short codes. */
  ipLocked: boolean;
  /** This short code is under distributed-attack protection across all IPs. */
  linkLocked: boolean;
  linkRetryAfterSeconds: number;
};

export type FailureRecordResult = {
  locked: boolean;
  retryAfterSeconds: number;
  remainingAttempts: number;
  ipLocked: boolean;
  linkLocked: boolean;
};

export interface RiskStore {
  checkLock(clientIp: string, shortCode: string, now?: Date): Promise<LockStatus>;
  recordFailure(clientIp: string, shortCode: string, now?: Date): Promise<FailureRecordResult>;
  clearLinkFailures(clientIp: string, shortCode: string): Promise<void>;
  unlockIp(clientIp: string): Promise<number>;
}

export function linkScopeKey(clientIp: string, shortCode: string): string {
  return `link:${clientIp}:${shortCode}`;
}

export function globalScopeKey(clientIp: string): string {
  return `ip:${clientIp}`;
}

/** Sentinel client_ip for a short code's failures aggregated across all visitors. */
export const LINK_GLOBAL_CLIENT_IP = '__all__';

export function linkGlobalScopeKey(shortCode: string): string {
  return `all:${shortCode}`;
}

type MemoryEntry = {
  clientIp: string;
  shortCode: string | null;
  failCount: number;
  windowStartedAt: Date;
  lockedUntil: Date | null;
};

export class MemoryRiskStore implements RiskStore {
  readonly #entries = new Map<string, MemoryEntry>();
  readonly #config: RiskConfig;

  constructor(config: Partial<RiskConfig> = DEFAULT_RISK_CONFIG) {
    this.#config = { ...DEFAULT_RISK_CONFIG, ...config };
  }

  #activeUntil(key: string, now: Date): Date | null {
    const entry = this.#entries.get(key);
    if (entry?.lockedUntil && entry.lockedUntil.getTime() > now.getTime()) {
      return entry.lockedUntil;
    }
    return null;
  }

  async checkLock(clientIp: string, shortCode: string, now: Date = new Date()): Promise<LockStatus> {
    const ipUntil = laterDate(
      this.#activeUntil(linkScopeKey(clientIp, shortCode), now),
      this.#activeUntil(globalScopeKey(clientIp), now),
    );
    const linkUntil = this.#activeUntil(linkGlobalScopeKey(shortCode), now);
    return buildLockStatus(ipUntil, linkUntil, now);
  }

  #bump(key: string, clientIp: string, shortCode: string | null, maxFails: number, windowMs: number, now: Date): {
    failCount: number;
    lockedUntil: Date | null;
  } {
    const existing = this.#entries.get(key);
    let failCount = 1;
    let windowStartedAt = now;
    if (existing && now.getTime() - existing.windowStartedAt.getTime() <= windowMs) {
      failCount = existing.failCount + 1;
      windowStartedAt = existing.windowStartedAt;
    }
    const lockedUntil =
      failCount >= maxFails ? new Date(now.getTime() + this.#config.lockDurationMs) : null;
    this.#entries.set(key, {
      clientIp,
      shortCode,
      failCount,
      windowStartedAt,
      lockedUntil,
    });
    return { failCount, lockedUntil };
  }

  async recordFailure(clientIp: string, shortCode: string, now: Date = new Date()): Promise<FailureRecordResult> {
    const perLink = this.#bump(
      linkScopeKey(clientIp, shortCode),
      clientIp,
      shortCode,
      this.#config.perLinkMaxFails,
      this.#config.perLinkWindowMs,
      now,
    );
    const global = this.#bump(
      globalScopeKey(clientIp),
      clientIp,
      null,
      this.#config.globalIpMaxFails,
      this.#config.globalIpWindowMs,
      now,
    );
    const linkGlobal = this.#bump(
      linkGlobalScopeKey(shortCode),
      LINK_GLOBAL_CLIENT_IP,
      shortCode,
      this.#config.linkGlobalMaxFails,
      this.#config.linkGlobalWindowMs,
      now,
    );

    return buildFailureResult(
      {
        perLink,
        global,
        linkGlobal,
      },
      this.#config,
      now,
    );
  }

  async relockAfterUnlockExhausted(clientIp: string, shortCode: string, now: Date = new Date()): Promise<void> {
    const key = linkScopeKey(clientIp, shortCode);
    const lockedUntil = new Date(now.getTime() + this.#config.lockDurationMs);
    const existing = this.#entries.get(key);
    this.#entries.set(key, {
      clientIp,
      shortCode,
      failCount: existing?.failCount ?? this.#config.perLinkMaxFails,
      windowStartedAt: existing?.windowStartedAt ?? now,
      lockedUntil,
    });
  }

  async clearLinkFailures(clientIp: string, shortCode: string): Promise<void> {
    this.#entries.delete(linkScopeKey(clientIp, shortCode));
  }

  async clearLinkLevelLock(shortCode: string): Promise<number> {
    return this.#entries.delete(linkGlobalScopeKey(shortCode)) ? 1 : 0;
  }

  async unlockIp(clientIp: string): Promise<number> {
    if (clientIp === LINK_GLOBAL_CLIENT_IP) {
      return 0;
    }
    let removed = 0;
    for (const [key, entry] of this.#entries.entries()) {
      if (entry.clientIp === clientIp) {
        this.#entries.delete(key);
        removed++;
      }
    }
    return removed;
  }
}

function laterDate(a: Date | null, b: Date | null): Date | null {
  if (a && b) return a.getTime() >= b.getTime() ? a : b;
  return a ?? b;
}

function activeLock(until: Date | null, now: Date): Date | null {
  return until && until.getTime() > now.getTime() ? until : null;
}

export function buildLockStatus(ipUntil: Date | null, linkUntil: Date | null, now: Date): LockStatus {
  const ip = activeLock(ipUntil, now);
  const link = activeLock(linkUntil, now);
  const lockedUntil = laterDate(ip, link);
  return {
    locked: Boolean(ip || link),
    retryAfterSeconds: lockedUntil ? Math.max(1, Math.ceil((lockedUntil.getTime() - now.getTime()) / 1000)) : 0,
    lockedUntil,
    ipLocked: Boolean(ip),
    linkLocked: Boolean(link),
    linkRetryAfterSeconds: link ? Math.max(1, Math.ceil((link.getTime() - now.getTime()) / 1000)) : 0,
  };
}

export function buildFailureResult(
  counts: {
    perLink: { failCount: number; lockedUntil: Date | null };
    global: { failCount: number; lockedUntil: Date | null };
    linkGlobal: { failCount: number; lockedUntil: Date | null };
  },
  config: RiskConfig,
  now: Date,
): FailureRecordResult {
  const ipUntil = laterDate(activeLock(counts.perLink.lockedUntil, now), activeLock(counts.global.lockedUntil, now));
  const linkUntil = activeLock(counts.linkGlobal.lockedUntil, now);
  const status = buildLockStatus(ipUntil, linkUntil, now);
  const remainingPerLink = Math.max(0, config.perLinkMaxFails - counts.perLink.failCount);
  const remainingGlobal = Math.max(0, config.globalIpMaxFails - counts.global.failCount);
  const remainingLink = Math.max(0, config.linkGlobalMaxFails - counts.linkGlobal.failCount);
  return {
    locked: status.locked,
    retryAfterSeconds: status.retryAfterSeconds,
    remainingAttempts: status.locked ? 0 : Math.min(remainingPerLink, remainingGlobal, remainingLink),
    ipLocked: status.ipLocked,
    linkLocked: status.linkLocked,
  };
}
