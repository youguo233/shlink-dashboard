
type TempUnlock = {
  ip: string;
  shortCode: string | null;
  expiresAt: number;
  remaining: number;
};

/** In-memory CAPTCHA unlock budget used by unit tests. */
export class MemoryCaptchaUnlocks {
  readonly rows = new Map<string, TempUnlock>();

  private key(ip: string, shortCode: string | null): string {
    return shortCode ? 'temp:' + ip + ':' + shortCode : 'temp:' + ip + ':*';
  }

  async grant(clientIp: string, shortCode: string | null, ttlMs: number, now = new Date(), remainingAttempts = 3): Promise<void> {
    this.rows.set(this.key(clientIp, shortCode), {
      ip: clientIp,
      shortCode,
      expiresAt: now.getTime() + ttlMs,
      remaining: Math.max(1, Math.floor(remainingAttempts)),
    });
  }

  private pick(clientIp: string, shortCode: string, now: Date): string | null {
    const nowMs = now.getTime();
    const specific = this.key(clientIp, shortCode);
    const wildcard = this.key(clientIp, null);
    for (const key of [specific, wildcard]) {
      const row = this.rows.get(key);
      if (row && row.expiresAt > nowMs && row.remaining > 0) return key;
    }
    return null;
  }

  async getActive(clientIp: string, shortCode: string, now = new Date()): Promise<{ remainingAttempts: number } | null> {
    const key = this.pick(clientIp, shortCode, now);
    if (!key) return null;
    return { remainingAttempts: this.rows.get(key)!.remaining };
  }

  async consume(clientIp: string, shortCode: string, now = new Date()): Promise<number | null> {
    const key = this.pick(clientIp, shortCode, now);
    if (!key) return null;
    const row = this.rows.get(key)!;
    row.remaining = Math.max(0, row.remaining - 1);
    const remaining = row.remaining;
    if (remaining <= 0) this.rows.delete(key);
    return remaining;
  }
}
