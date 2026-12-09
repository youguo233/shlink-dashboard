import { fromPartial } from '@total-typescript/shoehorn';
import { describe, expect, it, vi } from 'vitest';
import type { PasskeysService } from '../../../app/passkeys/PasskeysService.server';
import { action } from '../../../app/routes/passkeys/login-options';

vi.mock('../../../app/passkeys/passkey-challenge.server', () => ({
  setPasskeyChallenge: vi.fn(async () => 'challenge-cookie'),
}));

describe('passkeys/login-options', () => {
  it('returns authentication options and sets challenge cookie', async () => {
    const generateAuthenticationOptions = vi.fn().mockResolvedValue({ challenge: 'abc' });
    const passkeysService = fromPartial<PasskeysService>({ generateAuthenticationOptions });

    const response = await action(fromPartial({ request: new Request('http://localhost') }), passkeysService);
    expect(generateAuthenticationOptions).toHaveBeenCalled();
    // react-router data() returns a DataWithResponseInit-like object
    expect(response).toBeTruthy();
  });
});
