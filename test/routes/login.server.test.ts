import { fromPartial } from '@total-typescript/shoehorn';
import type { AuthHelper } from '../../app/auth/auth-helper.server';
import type { PasskeysService } from '../../app/passkeys/PasskeysService.server';
import { action, loader } from '../../app/routes/login';
import type { TurnstileService } from '../../app/turnstile/TurnstileService.server';
import { TurnstileVerificationError } from '../../app/turnstile/TurnstileService.server';

describe('login', () => {
  const login = vi.fn().mockResolvedValue(fromPartial({}));
  const isAuthenticated = vi.fn().mockResolvedValue(undefined);
  const authHelper = fromPartial<AuthHelper>({ login, isAuthenticated });

  const getPublicConfig = vi.fn().mockResolvedValue({ required: false });
  const verifyPasswordLoginToken = vi.fn().mockResolvedValue(undefined);
  const turnstileService = fromPartial<TurnstileService>({ getPublicConfig, verifyPasswordLoginToken });

  const isPasswordLoginDisabledForUsername = vi.fn().mockResolvedValue(false);
  const passkeysService = fromPartial<PasskeysService>({ isPasswordLoginDisabledForUsername });

  const formRequest = (fields: Record<string, string> = {}) => {
    const formData = new FormData();
    formData.set('username', fields.username ?? 'admin');
    formData.set('password', fields.password ?? 'secret');
    if (fields['cf-turnstile-response']) {
      formData.set('cf-turnstile-response', fields['cf-turnstile-response']);
    }
    return new Request('https://example.com/login', { method: 'POST', body: formData });
  };

  describe('action', () => {
    it('authenticates user when captcha is not required', async () => {
      const request = formRequest();
      const url = new URL('https://example.com');

      await action(fromPartial({ request, url }), authHelper, turnstileService, passkeysService);

      expect(verifyPasswordLoginToken).toHaveBeenCalled();
      expect(login).toHaveBeenCalledWith(request, url);
    });

    it.each([{ message: 'Incorrect password' }, { message: 'User not found' }])(
      'returns json response when credentials are incorrect',
      async ({ message }) => {
        login.mockRejectedValueOnce(new Error(message));

        const request = formRequest();
        const url = new URL('https://example.com');
        const response = await action(fromPartial({ request, url }), authHelper, turnstileService, passkeysService);

        expect(response).toEqual({ error: true });
      },
    );

    it('returns captcha error when Turnstile verification fails', async () => {
      verifyPasswordLoginToken.mockRejectedValueOnce(
        new TurnstileVerificationError('Captcha verification is required.'),
      );

      const request = formRequest();
      const url = new URL('https://example.com');
      const response = await action(fromPartial({ request, url }), authHelper, turnstileService, passkeysService);

      expect(response).toEqual({ error: 'captcha', message: 'Captcha verification is required.' });
      expect(login).not.toHaveBeenCalled();
    });

    it('rejects password login for admin when the account has a passkey, without checking the password', async () => {
      isPasswordLoginDisabledForUsername.mockResolvedValueOnce(true);

      const request = formRequest({ username: 'admin', password: 'whatever' });
      const response = await action(
        fromPartial({ request, url: new URL('https://example.com') }),
        authHelper,
        turnstileService,
        passkeysService,
      );

      expect(isPasswordLoginDisabledForUsername).toHaveBeenCalledWith('admin');
      expect(response).toEqual({
        error: 'passkey-required',
        message: 'This account can only sign in with a passkey. Please use "Sign in with passkey".',
      });
      expect(login).not.toHaveBeenCalled();
      expect(verifyPasswordLoginToken).not.toHaveBeenCalled();
    });

    it('keeps password login when the passkey restriction does not apply', async () => {
      isPasswordLoginDisabledForUsername.mockResolvedValueOnce(false);

      const request = formRequest({ username: 'yu' });
      const url = new URL('https://example.com');
      await action(fromPartial({ request, url }), authHelper, turnstileService, passkeysService);

      expect(isPasswordLoginDisabledForUsername).toHaveBeenCalledWith('yu');
      expect(login).toHaveBeenCalledWith(request, url);
    });

    it('re-throws unknown errors', async () => {
      const e = new Error('Unknown error');
      login.mockRejectedValueOnce(e);

      const request = formRequest();

      await expect(() => action(fromPartial({ request, url: new URL('https://example.com') }), authHelper, turnstileService, passkeysService)).rejects.toEqual(
        e,
      );
    });
  });

  describe('loader', () => {
    it('redirects if user is authenticated', async () => {
      isAuthenticated.mockResolvedValueOnce(true);

      const request = fromPartial<Request>({});
      const response = await loader(fromPartial({ request, url: new URL('https://example.com') }), authHelper, turnstileService);

      expect(response).instanceof(Response);
    });

    it('returns turnstile config if user is not authenticated', async () => {
      isAuthenticated.mockResolvedValueOnce(false);
      getPublicConfig.mockResolvedValueOnce({ required: false });

      const request = fromPartial<Request>({});
      const response = await loader(fromPartial({ request, url: new URL('https://example.com') }), authHelper, turnstileService);

      expect(response).toEqual({ turnstile: { required: false } });
    });
  });
});
