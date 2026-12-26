import { describe, expect, it } from 'vitest';
import {
  BoundedBurstLimiter,
  BoundedLockoutCache,
  isPlausibleShortCode,
  lockCacheKey,
} from '../../gate/limits';

describe('bounded gate guards', () => {
  it('evicts oldest burst keys so the map stays bounded', () => {
    const limiter = new BoundedBurstLimiter({ limit: 2, windowMs: 10_000, maxKeys: 3 });
    for (let i = 0; i < 10; i++) limiter.allow('ip-' + i, 1_000);
    expect(limiter.size).toBe(3);
  });

  it('throttles rapid hits from the same IP', () => {
    const limiter = new BoundedBurstLimiter({ limit: 3, windowMs: 10_000, maxKeys: 10 });
    expect(limiter.allow('a', 1_000)).toBe(true);
    expect(limiter.allow('a', 1_001)).toBe(true);
    expect(limiter.allow('a', 1_002)).toBe(true);
    expect(limiter.allow('a', 1_003)).toBe(false);
    expect(limiter.allow('b', 1_003)).toBe(true);
  });

  it('keeps the lockout cache bounded and invalidates it for an IP after unlock', () => {
    const cache = new BoundedLockoutCache({ ttlMs: 8_000, maxKeys: 2 });
    cache.set(lockCacheKey('1.1.1.1', 'a'), 30, 1_000);
    cache.set(lockCacheKey('1.1.1.1', 'b'), 30, 1_000);
    cache.set(lockCacheKey('2.2.2.2', 'c'), 30, 1_000);
    expect(cache.size).toBe(2);
    cache.set(lockCacheKey('9.9.9.9', 'z'), 12, 1_000);
    cache.invalidateIp('9.9.9.9');
    expect(cache.get(lockCacheKey('9.9.9.9', 'z'), 1_100)).toBeNull();
  });

  it('rejects oversized or invalid short codes before database work', () => {
    expect(isPlausibleShortCode('ok-code')).toBe(true);
    expect(isPlausibleShortCode('a'.repeat(129))).toBe(false);
    expect(isPlausibleShortCode('bad code')).toBe(false);
    expect(isPlausibleShortCode('a/b')).toBe(false);
  });
});
