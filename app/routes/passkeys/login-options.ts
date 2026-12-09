import type { ActionFunctionArgs } from 'react-router';
import { data } from 'react-router';
import { serverContainer } from '../../container/container.server';
import { setPasskeyChallenge } from '../../passkeys/passkey-challenge.server';
import { PasskeysService } from '../../passkeys/PasskeysService.server';

export async function action(
  { request: _request }: ActionFunctionArgs,
  passkeysService: PasskeysService = serverContainer[PasskeysService.name],
) {
  const options = await passkeysService.generateAuthenticationOptions();
  const challengeCookie = await setPasskeyChallenge({
    challenge: options.challenge,
    type: 'authentication',
  });

  return data(options, {
    headers: { 'Set-Cookie': challengeCookie },
  });
}
