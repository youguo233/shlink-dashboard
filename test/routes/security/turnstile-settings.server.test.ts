import { fromPartial } from '@total-typescript/shoehorn';
import type { TurnstileService } from '../../../app/turnstile/TurnstileService.server';
import { TurnstileVerificationError } from '../../../app/turnstile/TurnstileService.server';
import { action, loader } from '../../../app/routes/security/turnstile-settings';

describe('turnstile-settings', () => {
  const getAdminConfig = vi.fn();
  const saveAdminConfig = vi.fn();
  const turnstileService = fromPartial<TurnstileService>({ getAdminConfig, saveAdminConfig });

  describe('loader', () => {
    it('returns admin config without secret value', async () => {
      getAdminConfig.mockResolvedValue({ enabled: true, siteKey: 'site', secretConfigured: true });

      const result = await loader(fromPartial({}), turnstileService);

      expect(result).toEqual({ enabled: true, siteKey: 'site', secretConfigured: true });
      expect(result).not.toHaveProperty('secretKey');
    });
  });

  describe('action', () => {
    it('saves settings and returns success', async () => {
      saveAdminConfig.mockResolvedValue({ enabled: true, siteKey: 'site', secretConfigured: true });
      const formData = new FormData();
      formData.set('enabled', 'true');
      formData.set('siteKey', 'site');
      formData.set('secretKey', 'secret');
      const request = fromPartial<Request>({ formData: async () => formData });

      const result = await action(fromPartial({ request }), turnstileService);

      expect(saveAdminConfig).toHaveBeenCalledWith({ enabled: true, siteKey: 'site', secretKey: 'secret' });
      expect(result).toEqual({
        status: 'success',
        config: { enabled: true, siteKey: 'site', secretConfigured: true },
      });
      expect(result).not.toHaveProperty('config.secretKey');
    });

    it('returns validation error from service', async () => {
      saveAdminConfig.mockRejectedValue(new TurnstileVerificationError('keys required'));
      const formData = new FormData();
      formData.set('enabled', 'true');
      formData.set('siteKey', '');
      formData.set('secretKey', '');
      const request = fromPartial<Request>({ formData: async () => formData });

      const result = await action(fromPartial({ request }), turnstileService);

      expect(result).toEqual({ status: 'error', message: 'keys required' });
    });
  });
});
