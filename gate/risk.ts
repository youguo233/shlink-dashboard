export type RiskConfig = {
  perLinkMaxFails: number;
  perLinkWindowMs: number;
  globalIpMaxFails: number;
  globalIpWindowMs: number;
  lockDurationMs: number;
};

export const DEFAULT_RISK_CONFIG: RiskConfig = {
  perLinkMaxFails: Number(process.env.SHLINK_GATE_PER_LINK_MAX_FAILS ?? '5'),
  perLinkWindowMs: Number(process.env.SHLINK_GATE_WINDOW_MS ?? String(10 * 60 * 1000)),
  globalIpMaxFails: Number(process.env.SHLINK_GATE_GLOBAL_IP_MAX_FAILS ?? '15'),
  globalIpWindowMs: Number(process.env.SHLINK_GATE_WINDOW_MS ?? String(10 * 60 * 1000)),
  lockDurationMs: Number(process.env.SHLINK_GATE_LOCK_DURATION_MS ?? String(15 * 60 * 1000)),
};

export type LockStatus = {
  locked: boolean;
  retryAfterSeconds: number;
  lockedUntil: Date | null;
};

export type FailureRecordResult = {
  locked: boolean;
  retryAfterSeconds: number;
  remainingAttempts: number;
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

  constructor(config: RiskConfig = DEFAULT_RISK_CONFIG) {
    this.#config = config;
  }

  async checkLock(clientIp: string, shortCode: string, now: Date = new Date()): Promise<LockStatus> {
    const keys = [linkScopeKey(clientIp, shortCode), globalScopeKey(clientIp)];
    let maxLockedUntil: Date | null = null;
    for (const key of keys) {
      const entry = this.#entries.get(key);
      if (entry?.lockedUntil && entry.lockedUntil.getTime() > now.getTime()) {
        if (!maxLockedUntil || entry.lockedUntil.getTime() > maxLockedUntil.getTime()) {
          maxLockedUntil = entry.lockedUntil;
        }
      }
    }
    if (maxLockedUntil) {
      return {
        locked: true,
        retryAfterSeconds: Math.max(1, Math.ceil((maxLockedUntil.getTime() - now.getTime()) / 1000)),
        lockedUntil: maxLockedUntil,
      };
    }
    return { locked: false, retryAfterSeconds: 0, lockedUntil: null };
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

    const lockedUntil =
      perLink.lockedUntil && global.lockedUntil
        ? perLink.lockedUntil.getTime() >= global.lockedUntil.getTime()
          ? perLink.lockedUntil
          : global.lockedUntil
        : perLink.lockedUntil ?? global.lockedUntil;

    if (lockedUntil) {
      return {
        locked: true,
        retryAfterSeconds: Math.max(1, Math.ceil((lockedUntil.getTime() - now.getTime()) / 1000)),
        remainingAttempts: 0,
      };
    }

    const remainingPerLink = Math.max(0, this.#config.perLinkMaxFails - perLink.failCount);
    const remainingGlobal = Math.max(0, this.#config.globalIpMaxFails - global.failCount);
    return {
      locked: false,
      retryAfterSeconds: 0,
      remainingAttempts: Math.min(remainingPerLink, remainingGlobal),
    };
  }

  async clearLinkFailures(clientIp: string, shortCode: string): Promise<void> {
    this.#entries.delete(linkScopeKey(clientIp, shortCode));
  }

  async unlockIp(clientIp: string): Promise<number> {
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
