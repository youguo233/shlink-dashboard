import { faKey, faTrash } from '@fortawesome/free-solid-svg-icons';
import { FontAwesomeIcon } from '@fortawesome/react-fontawesome';
import { Button, LabelledInput } from '@shlinkio/shlink-frontend-kit';
import { browserSupportsWebAuthn, startRegistration } from '@simplewebauthn/browser';
import type { PublicKeyCredentialCreationOptionsJSON } from '@simplewebauthn/browser';
import type { FC } from 'react';
import { useCallback, useState } from 'react';
import { useFetcher, useRevalidator } from 'react-router';
import type { PasskeyListItem } from '../../passkeys/PasskeysService.server';

export type PasskeysPanelProps = {
  passkeys: PasskeyListItem[];
};

export const PasskeysPanel: FC<PasskeysPanelProps> = ({ passkeys }) => {
  const deleteFetcher = useFetcher<{ ok: boolean; error?: string }>();
  const revalidator = useRevalidator();
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const supported = typeof window === 'undefined' ? true : browserSupportsWebAuthn();

  const registerPasskey = useCallback(async () => {
    setError(null);
    setMessage(null);
    setBusy(true);
    try {
      const optionsResponse = await fetch('/passkeys/register/options', {
        method: 'POST',
        credentials: 'same-origin',
      });
      if (!optionsResponse.ok) {
        throw new Error('Could not start passkey registration');
      }
      const optionsJSON = (await optionsResponse.json()) as PublicKeyCredentialCreationOptionsJSON;
      const attestation = await startRegistration({ optionsJSON });
      const verifyResponse = await fetch('/passkeys/register/verify', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ response: attestation, name: name.trim() || undefined }),
      });
      const payload = await verifyResponse.json();
      if (!verifyResponse.ok || !payload.ok) {
        throw new Error(payload.error ?? 'Passkey registration failed');
      }
      setName('');
      setMessage('Passkey registered');
      void revalidator.revalidate();
    } catch (e: any) {
      setError(e?.message ?? 'Passkey registration failed');
    } finally {
      setBusy(false);
    }
  }, [name, revalidator]);

  return (
    <div className="flex flex-col gap-4">
      {!supported && <div className="text-danger">This browser does not support passkeys / WebAuthn.</div>}

      {passkeys.length === 0 ? (
        <p className="text-sm opacity-80">No passkeys registered yet.</p>
      ) : (
        <ul className="flex flex-col gap-2">
          {passkeys.map((passkey) => (
            <li
              key={passkey.publicId}
              className="flex items-center justify-between gap-3 border border-gray-200 dark:border-gray-700 rounded px-3 py-2"
            >
              <div className="min-w-0">
                <div className="font-medium truncate">{passkey.name}</div>
                <div className="text-xs opacity-70">
                  Added {new Date(passkey.createdAt).toLocaleString()}
                  {passkey.lastUsedAt ? ` · Last used ${new Date(passkey.lastUsedAt).toLocaleString()}` : ''}
                </div>
              </div>
              <deleteFetcher.Form method="post" action="/passkeys/delete">
                <input type="hidden" name="publicId" value={passkey.publicId} />
                <Button
                  type="submit"
                  variant="secondary"
                  disabled={deleteFetcher.state !== 'idle'}
                  aria-label={`Delete passkey ${passkey.name}`}
                >
                  <FontAwesomeIcon icon={faTrash} />
                </Button>
              </deleteFetcher.Form>
            </li>
          ))}
        </ul>
      )}

      <div className="flex flex-col gap-3">
        <LabelledInput
          label="Passkey name (optional):"
          name="passkeyName"
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="e.g. MacBook Touch ID"
          disabled={busy || !supported}
        />
        <Button solid type="button" onClick={registerPasskey} disabled={busy || !supported}>
          <FontAwesomeIcon icon={faKey} className="mr-2" />
          {busy ? 'Waiting for authenticator...' : 'Register passkey'}
        </Button>
        {message && <div className="text-sm text-success">{message}</div>}
        {error && (
          <div className="text-danger" data-testid="passkey-register-error">
            {error}
          </div>
        )}
        {deleteFetcher.data && !deleteFetcher.data.ok && (
          <div className="text-danger">{deleteFetcher.data.error ?? 'Could not delete passkey'}</div>
        )}
      </div>
    </div>
  );
};
