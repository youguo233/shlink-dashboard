/**
 * Bounded in-memory guards for the public gate.
 * Maps are capped so spoofed or distributed floods cannot grow memory without bound.
 */

export const DEFAULT_GUARD_MAX_KEYS = 5_000;

type BurstEntry = { count: number; windowStart: number };

export class BoundedBurstLimiter {
  readonly #entries = new Map<string, BurstEntry>();
  readonly #maxKeys: number;
  readonly #limit: number;
  readonly #windowMs: number;

  constructor(opts: { limit: number; windowMs: number; maxKeys?: number }) {
    this.#limit = opts.limit;
    this.#windowMs = opts.windowMs;
    this.#maxKeys = opts.maxKeys ?? DEFAULT_GUARD_MAX_KEYS;
  }

  get size(): number {
    return this.#entries.size;
  }

  /** Returns true when this key is still allowed. Counts the current hit. */
  allow(key: string, now = Date.now()): boolean {
    const existing = this.#entries.get(key);
    if (existing && now - existing.windowStart < this.#windowMs) {
      existing.count += 1;
      this.#touch(key, existing);
      return existing.count <= this.#limit;
    }
    const fresh = { count: 1, windowStart: now };
    this.#entries.delete(key);
    this.#entries.set(key, fresh);
    this.#evict();
    return true;
  }

  #touch(key: string, entry: BurstEntry): void {
    this.#entries.delete(key);
    this.#entries.set(key, entry);
  }

  #evict(): void {
    while (this.#entries.size > this.#maxKeys) {
      const oldest = this.#entries.keys().next().value;
      if (oldest === undefined) break;
      this.#entries.delete(oldest);
    }
  }
}

type LockCacheEntry = { expiresAt: number; retryAfterSeconds: number };

export class BoundedLockoutCache {
  readonly #entries = new Map<string, LockCacheEntry>();
  readonly #maxKeys: number;
  readonly #ttlMs: number;

  constructor(opts: { ttlMs?: number; maxKeys?: number } = {}) {
    this.#ttlMs = opts.ttlMs ?? 8_000;
    this.#maxKeys = opts.maxKeys ?? DEFAULT_GUARD_MAX_KEYS;
  }

  get size(): number {
    return this.#entries.size;
  }

  get(key: string, now = Date.now()): { retryAfterSeconds: number } | null {
    const entry = this.#entries.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= now) {
      this.#entries.delete(key);
      return null;
    }
    this.#entries.delete(key);
    this.#entries.set(key, entry);
    return { retryAfterSeconds: entry.retryAfterSeconds };
  }

  set(key: string, retryAfterSeconds: number, now = Date.now()): void {
    this.#entries.delete(key);
    this.#entries.set(key, {
      expiresAt: now + this.#ttlMs,
      retryAfterSeconds: Math.max(1, retryAfterSeconds),
    });
    while (this.#entries.size > this.#maxKeys) {
      const oldest = this.#entries.keys().next().value;
      if (oldest === undefined) break;
      this.#entries.delete(oldest);
    }
  }

  invalidateIp(clientIp: string): void {
    const prefix = clientIp + '|';
    for (const key of [...this.#entries.keys()]) {
      if (key === clientIp || key.startsWith(prefix)) this.#entries.delete(key);
    }
  }

  invalidate(key: string): void {
    this.#entries.delete(key);
  }
}

export function lockCacheKey(clientIp: string, shortCode: string): string {
  return clientIp + '|' + shortCode;
}

export const MAX_SHORT_CODE_LENGTH = 128;
export const MAX_PASSWORD_LENGTH = 256;
export const MAX_GATE_BODY_BYTES = 8 * 1024;

/** Reject oversized or obviously invalid short codes before any database or crypto work. */
export function isPlausibleShortCode(shortCode: string): boolean {
  if (!shortCode || shortCode.length > MAX_SHORT_CODE_LENGTH) return false;
  for (let i = 0; i < shortCode.length; i++) {
    const code = shortCode.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) return false;
    const ch = shortCode[i];
    if (ch === '/' || ch === '\\' || ch === '?' || ch === '#') return false;
  }
  return true;
}

export function unlockMaxAttempts(): number {
  const raw = Number(process.env.SHLINK_GATE_UNLOCK_MAX_ATTEMPTS ?? '3');
  if (!Number.isFinite(raw) || raw < 1) return 3;
  return Math.min(20, Math.floor(raw));
}
