import type { EntityManager } from '@mikro-orm/core';
import { fromPartial } from '@total-typescript/shoehorn';
import type { TurnstileSettings } from '../../app/entities/TurnstileSettings';
import {
  TurnstileService,
  TurnstileVerificationError,
} from '../../app/turnstile/TurnstileService.server';

describe('TurnstileService', () => {
  const findOne = vi.fn();
  const create = vi.fn();
  const persist = vi.fn(() => ({ flush: vi.fn() }));
  const flush = vi.fn();
  const em = fromPartial<EntityManager>({ findOne, create, persist, flush });
  let service: TurnstileService;

  beforeEach(() => {
    service = new TurnstileService(em);
    vi.stubGlobal('fetch', vi.fn());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  const settings = (overrides: Partial<TurnstileSettings> = {}) =>
    fromPartial<TurnstileSettings>({
      enabled: false,
      siteKey: '',
      secretKey: '',
      ...overrides,
    });

  describe('getPublicConfig', () => {
    it('returns not required when Turnstile is disabled', async () => {
      findOne.mockResolvedValue(settings({ enabled: false, siteKey: 'site', secretKey: 'secret' }));

      await expect(service.getPublicConfig()).resolves.toEqual({ required: false });
    });

    it('returns not required when keys are missing even if enabled', async () => {
      findOne.mockResolvedValue(settings({ enabled: true, siteKey: 'site', secretKey: '' }));

      await expect(service.getPublicConfig()).resolves.toEqual({ required: false });
    });

    it('returns site key when enforced', async () => {
      findOne.mockResolvedValue(settings({ enabled: true, siteKey: 'site-key', secretKey: 'secret' }));

      await expect(service.getPublicConfig()).resolves.toEqual({ required: true, siteKey: 'site-key' });
    });
  });

  describe('getAdminConfig', () => {
    it('never returns the secret key', async () => {
      findOne.mockResolvedValue(settings({ enabled: true, siteKey: 'site', secretKey: 'super-secret' }));

      const config = await service.getAdminConfig();

      expect(config).toEqual({ enabled: true, siteKey: 'site', secretConfigured: true });
      expect(JSON.stringify(config)).not.toContain('super-secret');
    });

    it('reports when secret is not configured', async () => {
      findOne.mockResolvedValue(settings({ enabled: false, siteKey: '', secretKey: '' }));

      await expect(service.getAdminConfig()).resolves.toEqual({
        enabled: false,
        siteKey: '',
        secretConfigured: false,
      });
    });
  });

  describe('saveAdminConfig', () => {
    it('keeps existing secret when the field is left blank', async () => {
      const existing = settings({ enabled: false, siteKey: 'old', secretKey: 'keep-me' });
      findOne.mockResolvedValue(existing);

      const config = await service.saveAdminConfig({ enabled: true, siteKey: 'new-site', secretKey: '' });

      expect(existing.secretKey).toBe('keep-me');
      expect(existing.siteKey).toBe('new-site');
      expect(existing.enabled).toBe(true);
      expect(flush).toHaveBeenCalledOnce();
      expect(config.secretConfigured).toBe(true);
    });

    it('replaces secret when a new value is provided', async () => {
      const existing = settings({ enabled: true, siteKey: 'site', secretKey: 'old-secret' });
      findOne.mockResolvedValue(existing);

      await service.saveAdminConfig({ enabled: true, siteKey: 'site', secretKey: 'new-secret' });

      expect(existing.secretKey).toBe('new-secret');
    });

    it('rejects enabling without both keys', async () => {
      findOne.mockResolvedValue(settings({ enabled: false, siteKey: '', secretKey: '' }));

      await expect(service.saveAdminConfig({ enabled: true, siteKey: 'only-site', secretKey: '' })).rejects.toThrow(
        TurnstileVerificationError,
      );
    });
  });

  describe('verifyPasswordLoginToken', () => {
    it('does nothing when Turnstile is not enforced', async () => {
      findOne.mockResolvedValue(settings({ enabled: false }));

      await expect(service.verifyPasswordLoginToken(null)).resolves.toBeUndefined();
      expect(fetch).not.toHaveBeenCalled();
    });

    it('rejects missing token when enforced', async () => {
      findOne.mockResolvedValue(settings({ enabled: true, siteKey: 'site', secretKey: 'secret' }));

      await expect(service.verifyPasswordLoginToken(null)).rejects.toThrow(/Captcha verification is required/);
      expect(fetch).not.toHaveBeenCalled();
    });

    it('rejects invalid token when siteverify returns success=false', async () => {
      findOne.mockResolvedValue(settings({ enabled: true, siteKey: 'site', secretKey: 'secret' }));
      vi.mocked(fetch).mockResolvedValue(
        fromPartial<Response>({
          ok: true,
          json: async () => ({ success: false }),
        }),
      );

      await expect(service.verifyPasswordLoginToken('bad-token')).rejects.toThrow(/Captcha verification failed/);
    });

    it('fails closed when siteverify cannot be reached', async () => {
      findOne.mockResolvedValue(settings({ enabled: true, siteKey: 'site', secretKey: 'secret' }));
      vi.mocked(fetch).mockRejectedValue(new Error('network down'));

      await expect(service.verifyPasswordLoginToken('token')).rejects.toThrow(/unavailable/);
    });

    it('accepts a valid token', async () => {
      findOne.mockResolvedValue(settings({ enabled: true, siteKey: 'site', secretKey: 'secret' }));
      vi.mocked(fetch).mockResolvedValue(
        fromPartial<Response>({
          ok: true,
          json: async () => ({ success: true }),
        }),
      );

      await expect(service.verifyPasswordLoginToken('good-token', '1.2.3.4')).resolves.toBeUndefined();
      expect(fetch).toHaveBeenCalledOnce();
    });
  });
});
