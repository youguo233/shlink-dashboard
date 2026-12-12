import { Button, LabelledInput, SimpleCard } from '@shlinkio/shlink-frontend-kit';
import { browserSupportsWebAuthn, startAuthentication } from '@simplewebauthn/browser';
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/browser';
import { useCallback, useEffect, useRef, useState } from 'react';
import type { ActionFunctionArgs, LoaderFunctionArgs } from 'react-router';
import { redirect, useFetcher, useLoaderData } from 'react-router';
import { AuthHelper } from '../auth/auth-helper.server';
import { CenteredContentLayout } from '../common/CenteredContentLayout';
import { PasskeysService } from '../passkeys/PasskeysService.server';
import { serverContainer } from '../container/container.server';
import {
  TurnstileService,
  TurnstileVerificationError,
  type TurnstilePublicConfig,
} from '../turnstile/TurnstileService.server';

const INCORRECT_CREDENTIAL_ERROR_PREFIXES = ['Incorrect password', 'User not found'];

declare global {
  interface Window {
    turnstile?: {
      render: (
        element: HTMLElement,
        options: { sitekey: string; theme?: string; callback?: (token: string) => void },
      ) => string;
      reset: (widgetId?: string) => void;
      remove: (widgetId?: string) => void;
    };
  }
}

export async function loader(
  { request, url }: LoaderFunctionArgs,
  authHelper: AuthHelper = serverContainer[AuthHelper.name],
  turnstileService: TurnstileService = serverContainer[TurnstileService.name],
) {
  // If the user is already authenticated, redirect to home
  const isAuthenticated = await authHelper.isAuthenticated(request, url);
  if (isAuthenticated) {
    return redirect('/');
  }

  const turnstile = await turnstileService.getPublicConfig();
  return { turnstile };
}

export async function action(
  { request, url }: ActionFunctionArgs,
  authHelper: AuthHelper = serverContainer[AuthHelper.name],
  turnstileService: TurnstileService = serverContainer[TurnstileService.name],
  passkeysService: PasskeysService = serverContainer[PasskeysService.name],
) {
  try {
    // Clone so Turnstile can read the form without consuming the body used by remix-auth
    const formData = await request.clone().formData();

    // The "admin" account may only sign in with a passkey once it has one registered.
    // Reject before any password verification happens.
    const username = formData.get('username');
    if (typeof username === 'string' && (await passkeysService.isPasswordLoginDisabledForUsername(username))) {
      return {
        error: 'passkey-required' as const,
        message: 'This account can only sign in with a passkey. Please use "Sign in with passkey".',
      };
    }

    const token = formData.get('cf-turnstile-response');
    const remoteIp =
      request.headers.get('cf-connecting-ip') ??
      request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ??
      null;

    await turnstileService.verifyPasswordLoginToken(typeof token === 'string' ? token : null, remoteIp);

    return await authHelper.login(request, url);
  } catch (e: any) {
    if (e instanceof TurnstileVerificationError) {
      return { error: 'captcha' as const, message: e.message };
    }

    // TODO Use a more robust way to detect errors
    if (INCORRECT_CREDENTIAL_ERROR_PREFIXES.some((prefix) => e.message.startsWith(prefix))) {
      return { error: true as const };
    }

    throw e;
  }
}

function TurnstileWidget({ siteKey }: { siteKey: string }) {
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const container = containerRef.current;
    if (!container || !siteKey) {
      return;
    }

    let cancelled = false;
    let widgetId: string | undefined;
    let scriptEl: HTMLScriptElement | null = null;

    const renderWidget = () => {
      if (cancelled || !window.turnstile || !containerRef.current) {
        return;
      }
      widgetId = window.turnstile.render(containerRef.current, {
        sitekey: siteKey,
        theme: 'auto',
      });
    };

    if (window.turnstile) {
      renderWidget();
    } else {
      const existing = document.querySelector<HTMLScriptElement>('script[data-turnstile-api]');
      if (existing) {
        existing.addEventListener('load', renderWidget);
        scriptEl = existing;
      } else {
        scriptEl = document.createElement('script');
        scriptEl.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
        scriptEl.async = true;
        scriptEl.dataset.turnstileApi = 'true';
        scriptEl.addEventListener('load', renderWidget);
        document.head.appendChild(scriptEl);
      }
    }

    return () => {
      cancelled = true;
      scriptEl?.removeEventListener('load', renderWidget);
      if (widgetId && window.turnstile) {
        try {
          window.turnstile.remove(widgetId);
        } catch {
          // ignore
        }
      }
    };
  }, [siteKey]);

  return <div ref={containerRef} className="flex justify-center" data-testid="turnstile-widget" />;
}

export default function Login() {
  const { turnstile } = useLoaderData() as { turnstile: TurnstilePublicConfig };
  const fetcher = useFetcher<typeof action>();
  const isSaving = fetcher.state === 'submitting';
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [passkeyError, setPasskeyError] = useState<string | null>(null);
  const passkeySupported = typeof window === 'undefined' ? true : browserSupportsWebAuthn();

  const loginWithPasskey = useCallback(async () => {
    setPasskeyError(null);
    setPasskeyBusy(true);
    try {
      const optionsResponse = await fetch('/passkeys/login/options', {
        method: 'POST',
        credentials: 'same-origin',
      });
      if (!optionsResponse.ok) {
        throw new Error('Could not start passkey login');
      }
      const optionsJSON = (await optionsResponse.json()) as PublicKeyCredentialRequestOptionsJSON;
      const assertion = await startAuthentication({ optionsJSON });
      const verifyResponse = await fetch('/passkeys/login/verify' + window.location.search, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ response: assertion }),
        redirect: 'manual',
      });

      if (verifyResponse.status >= 300 && verifyResponse.status < 400) {
        const location = verifyResponse.headers.get('Location') ?? '/';
        window.location.assign(location);
        return;
      }

      if (verifyResponse.type === 'opaqueredirect') {
        window.location.assign('/');
        return;
      }

      let message = 'Passkey login failed';
      try {
        const payload = await verifyResponse.json();
        if (payload?.error) {
          message = payload.error;
        }
      } catch {
        // ignore JSON parse errors
      }
      throw new Error(message);
    } catch (e: any) {
      setPasskeyError(e?.message ?? 'Passkey login failed');
      setPasskeyBusy(false);
    }
  }, []);

  return (
    <CenteredContentLayout>
      <SimpleCard>
        <fetcher.Form method="post" className="flex flex-col gap-4">
          <LabelledInput label="Username:" name="username" hiddenRequired />
          <LabelledInput label="Password:" type="password" name="password" hiddenRequired />
          {turnstile.required && <TurnstileWidget siteKey={turnstile.siteKey} />}
          <Button solid type="submit" disabled={isSaving || passkeyBusy}>
            {isSaving ? 'Logging in...' : 'Login'}
          </Button>
          {fetcher.data && 'error' in fetcher.data && fetcher.data.error === true && (
            <div className="text-danger" data-testid="error-message">
              Username or password are incorrect
            </div>
          )}
          {fetcher.data && 'error' in fetcher.data && fetcher.data.error === 'passkey-required' && (
            <div className="text-danger" data-testid="passkey-required-error">
              {'message' in fetcher.data && fetcher.data.message
                ? fetcher.data.message
                : 'This account can only sign in with a passkey.'}
            </div>
          )}
          {fetcher.data && 'error' in fetcher.data && fetcher.data.error === 'captcha' && (
            <div className="text-danger" data-testid="captcha-error">
              {'message' in fetcher.data && fetcher.data.message
                ? fetcher.data.message
                : 'Captcha verification failed. Please try again.'}
            </div>
          )}
        </fetcher.Form>

        <div className="flex flex-col gap-3 mt-6 pt-4 border-t border-gray-200 dark:border-gray-700">
          <Button
            type="button"
            variant="secondary"
            solid
            onClick={loginWithPasskey}
            disabled={!passkeySupported || isSaving || passkeyBusy}
          >
            {passkeyBusy ? 'Waiting for authenticator...' : 'Sign in with passkey'}
          </Button>
          {!passkeySupported && <div className="text-sm opacity-70">Passkeys are not supported in this browser.</div>}
          {passkeyError && (
            <div className="text-danger" data-testid="passkey-error">
              {passkeyError}
            </div>
          )}
        </div>
      </SimpleCard>
    </CenteredContentLayout>
  );
}
