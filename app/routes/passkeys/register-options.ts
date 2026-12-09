import type { ActionFunctionArgs } from 'react-router';
import { data } from 'react-router';
import { serverContainer } from '../../container/container.server';
import { authMiddleware, sessionContext } from '../../middleware/middleware.server';
import { setPasskeyChallenge } from '../../passkeys/passkey-challenge.server';
import { PasskeysService } from '../../passkeys/PasskeysService.server';

export const middleware = [authMiddleware];

export async function action(
  { context }: ActionFunctionArgs,
  passkeysService: PasskeysService = serverContainer[PasskeysService.name],
) {
  const sessionData = context.get(sessionContext);
  const options = await passkeysService.generateRegistrationOptionsForUser(sessionData.publicId);
  const challengeCookie = await setPasskeyChallenge({
    challenge: options.challenge,
    type: 'registration',
    userPublicId: sessionData.publicId,
  });

  return data(options, {
    headers: { 'Set-Cookie': challengeCookie },
  });
}
