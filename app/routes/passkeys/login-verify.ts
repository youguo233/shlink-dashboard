import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import type { ActionFunctionArgs } from 'react-router';
import { data } from 'react-router';
import { AuthHelper } from '../../auth/auth-helper.server';
import { serverContainer } from '../../container/container.server';
import { clearPasskeyChallenge, readPasskeyChallenge } from '../../passkeys/passkey-challenge.server';
import { PasskeysService } from '../../passkeys/PasskeysService.server';
import { badRequest } from '../../utils/response.server';

type LoginVerifyBody = {
  response: AuthenticationResponseJSON;
};

export async function action(
  { request, url }: ActionFunctionArgs,
  passkeysService: PasskeysService = serverContainer[PasskeysService.name],
  authHelper: AuthHelper = serverContainer[AuthHelper.name],
) {
  const challenge = await readPasskeyChallenge(request, 'authentication');
  if (!challenge) {
    return badRequest(JSON.stringify({ error: 'Missing or expired passkey challenge' }));
  }

  const body = (await request.json()) as LoginVerifyBody;
  if (!body?.response) {
    return badRequest(JSON.stringify({ error: 'Missing authentication response' }));
  }

  try {
    const sessionData = await passkeysService.verifyAuthentication(body.response, challenge.challenge);
    const clearCookie = await clearPasskeyChallenge();
    const redirectResponse = await authHelper.loginWithSessionData(request, url, sessionData);

    // Merge challenge-clear cookie into redirect response
    redirectResponse.headers.append('Set-Cookie', clearCookie);
    return redirectResponse;
  } catch (e: any) {
    const clearCookie = await clearPasskeyChallenge();
    return data(
      { ok: false, error: e?.message ?? 'Passkey login failed' },
      { status: 400, headers: { 'Set-Cookie': clearCookie } },
    );
  }
}
