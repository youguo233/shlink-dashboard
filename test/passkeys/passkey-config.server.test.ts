import { afterEach, describe, expect, it, vi } from 'vitest';

describe('passkey-config', () => {
  afterEach(() => {
    vi.resetModules();
    vi.unstubAllEnvs();
  });

  it('uses localhost defaults outside production', async () => {
    vi.stubEnv('NODE_ENV', 'development');
    const { getPasskeyConfig } = await import('../../app/passkeys/passkey-config.server');
    expect(getPasskeyConfig()).toEqual({
      rpName: 'Shlink dashboard',
      rpID: 'localhost',
      origin: 'http://localhost:3005',
    });
  });

  it('reads explicit env overrides', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('SHLINK_DASHBOARD_PASSKEY_RP_ID', 'dash.example.com');
    vi.stubEnv('SHLINK_DASHBOARD_PASSKEY_ORIGIN', 'https://dash.example.com');
    vi.stubEnv('SHLINK_DASHBOARD_PASSKEY_RP_NAME', 'My Shortener');
    const { getPasskeyConfig } = await import('../../app/passkeys/passkey-config.server');
    expect(getPasskeyConfig()).toEqual({
      rpName: 'My Shortener',
      rpID: 'dash.example.com',
      origin: 'https://dash.example.com',
    });
  });

  it('throws in production without RP config', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    const { getPasskeyConfig } = await import('../../app/passkeys/passkey-config.server');
    expect(() => getPasskeyConfig()).toThrow(/PASSKEY_RP_ID/);
  });
});
