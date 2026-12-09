import type { RegistrationResponseJSON } from '@simplewebauthn/server';
import type { ActionFunctionArgs } from 'react-router';
import { data } from 'react-router';
import { serverContainer } from '../../container/container.server';
import { authMiddleware, sessionContext } from '../../middleware/middleware.server';
import { clearPasskeyChallenge, readPasskeyChallenge } from '../../passkeys/passkey-challenge.server';
import { PasskeysService } from '../../passkeys/PasskeysService.server';
import { badRequest } from '../../utils/response.server';

export const middleware = [authMiddleware];

type RegisterVerifyBody = {
  response: RegistrationResponseJSON;
  name?: string;
};

export async function action(
  { request, context }: ActionFunctionArgs,
  passkeysService: PasskeysService = serverContainer[PasskeysService.name],
) {
  const sessionData = context.get(sessionContext);
  const challenge = await readPasskeyChallenge(request, 'registration');
  if (!challenge || challenge.userPublicId !== sessionData.publicId) {
    return badRequest(JSON.stringify({ error: 'Missing or expired passkey challenge' }));
  }

  const body = (await request.json()) as RegisterVerifyBody;
  if (!body?.response) {
    return badRequest(JSON.stringify({ error: 'Missing registration response' }));
  }

  try {
    const credential = await passkeysService.verifyRegistration(
      sessionData.publicId,
      body.response,
      challenge.challenge,
      body.name,
    );
    const clearCookie = await clearPasskeyChallenge();
    return data({ ok: true, credential }, { headers: { 'Set-Cookie': clearCookie } });
  } catch (e: any) {
    const clearCookie = await clearPasskeyChallenge();
    return data(
      { ok: false, error: e?.message ?? 'Passkey registration failed' },
      { status: 400, headers: { 'Set-Cookie': clearCookie } },
    );
  }
}
