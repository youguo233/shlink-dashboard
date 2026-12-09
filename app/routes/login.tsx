import { Button, LabelledInput, SimpleCard } from '@shlinkio/shlink-frontend-kit';
import { browserSupportsWebAuthn, startAuthentication } from '@simplewebauthn/browser';
import type { PublicKeyCredentialRequestOptionsJSON } from '@simplewebauthn/browser';
import { useCallback, useState } from 'react';
import type { ActionFunctionArgs, LoaderFunctionArgs } from 'react-router';
import { redirect, useFetcher } from 'react-router';
import { AuthHelper } from '../auth/auth-helper.server';
import { CenteredContentLayout } from '../common/CenteredContentLayout';
import { serverContainer } from '../container/container.server';

const INCORRECT_CREDENTIAL_ERROR_PREFIXES = ['Incorrect password', 'User not found'];

export async function loader(
  { request, url }: LoaderFunctionArgs,
  authHelper: AuthHelper = serverContainer[AuthHelper.name],
) {
  // If the user is already authenticated, redirect to home
  const isAuthenticated = await authHelper.isAuthenticated(request, url);
  return isAuthenticated ? redirect('/') : {};
}

export async function action(
  { request, url }: ActionFunctionArgs,
  authHelper: AuthHelper = serverContainer[AuthHelper.name],
) {
  try {
    return await authHelper.login(request, url);
  } catch (e: any) {
    // TODO Use a more robust way to detect errors
    if (INCORRECT_CREDENTIAL_ERROR_PREFIXES.some((prefix) => e.message.startsWith(prefix))) {
      return { error: true };
    }

    throw e;
  }
}

export default function Login() {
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
      const verifyResponse = await fetch(`/passkeys/login/verify${window.location.search}`, {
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
          <Button solid type="submit" disabled={isSaving || passkeyBusy}>
            {isSaving ? 'Logging in...' : 'Login'}
          </Button>
          {fetcher.data && 'error' in fetcher.data && fetcher.data.error && (
            <div className="text-danger" data-testid="error-message">
              Username or password are incorrect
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
