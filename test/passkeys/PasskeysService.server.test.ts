import { fromPartial } from '@total-typescript/shoehorn';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { PasskeysRepository } from '../../app/passkeys/PasskeysRepository.server';
import { PasskeysService } from '../../app/passkeys/PasskeysService.server';
import type { UsersService } from '../../app/users/UsersService.server';
import { NotFoundError } from '../../app/validation/NotFoundError.server';

vi.mock('../../app/passkeys/passkey-config.server', () => ({
  getPasskeyConfig: () => ({
    rpName: 'Test',
    rpID: 'localhost',
    origin: 'http://localhost:3005',
  }),
}));

vi.mock('@simplewebauthn/server', () => ({
  generateRegistrationOptions: vi.fn(async () => ({ challenge: 'reg-challenge', rp: { id: 'localhost' } })),
  generateAuthenticationOptions: vi.fn(async () => ({ challenge: 'auth-challenge' })),
  verifyRegistrationResponse: vi.fn(),
  verifyAuthenticationResponse: vi.fn(),
}));

vi.mock('@simplewebauthn/server/helpers', () => ({
  isoBase64URL: {
    fromBuffer: (buf: Uint8Array) => Buffer.from(buf).toString('base64url'),
    toBuffer: (value: string) => new Uint8Array(Buffer.from(value, 'base64url')),
  },
}));

describe('PasskeysService', () => {
  const findByUserPublicId = vi.fn();
  const findByCredentialId = vi.fn();
  const createCredential = vi.fn();
  const deleteByPublicIdForUser = vi.fn();
  const flush = vi.fn();
  const getUserById = vi.fn();
  const findUserByUsername = vi.fn();

  const passkeysRepository = fromPartial<PasskeysRepository>({
    findByUserPublicId,
    findByCredentialId,
    createCredential,
    deleteByPublicIdForUser,
    flush,
  });
  const usersService = fromPartial<UsersService>({ getUserById, findUserByUsername });
  const setUp = () => new PasskeysService(passkeysRepository, usersService);

  beforeEach(() => {
    findByUserPublicId.mockResolvedValue([]);
    getUserById.mockResolvedValue({
      publicId: 'user-1',
      username: 'alice',
      displayName: 'Alice',
    });
  });

  it('lists passkeys for a user', async () => {
    findByUserPublicId.mockResolvedValue([
      {
        publicId: 'pk-1',
        name: 'Laptop',
        createdAt: new Date('2026-01-01'),
        lastUsedAt: null,
        transports: ['internal'],
      },
    ]);

    const result = await setUp().listForUser('user-1');
    expect(result).toEqual([
      {
        publicId: 'pk-1',
        name: 'Laptop',
        createdAt: new Date('2026-01-01'),
        lastUsedAt: null,
        transports: ['internal'],
      },
    ]);
  });

  it('generates registration options', async () => {
    const { generateRegistrationOptions } = await import('@simplewebauthn/server');
    const options = await setUp().generateRegistrationOptionsForUser('user-1');
    expect(options.challenge).toEqual('reg-challenge');
    expect(generateRegistrationOptions).toHaveBeenCalled();
  });

  it('verifies registration and stores credential', async () => {
    const { verifyRegistrationResponse } = await import('@simplewebauthn/server');
    (verifyRegistrationResponse as any).mockResolvedValue({
      verified: true,
      registrationInfo: {
        credential: {
          id: 'cred-1',
          publicKey: new Uint8Array([1, 2, 3]),
          counter: 0,
          transports: ['internal'],
        },
        credentialDeviceType: 'singleDevice',
        credentialBackedUp: false,
      },
    });
    createCredential.mockResolvedValue({
      publicId: 'pk-1',
      name: 'My key',
      createdAt: new Date('2026-01-02'),
      lastUsedAt: null,
      transports: ['internal'],
    });

    const result = await setUp().verifyRegistration('user-1', fromPartial({ id: 'cred-1' }), 'reg-challenge', 'My key');
    expect(result.publicId).toEqual('pk-1');
    expect(createCredential).toHaveBeenCalledWith(
      expect.objectContaining({
        credentialId: 'cred-1',
        name: 'My key',
      }),
    );
    expect(verifyRegistrationResponse).toHaveBeenCalledWith(
      expect.objectContaining({ requireUserVerification: false }),
    );
  });

  it('throws when registration verification fails', async () => {
    const { verifyRegistrationResponse } = await import('@simplewebauthn/server');
    (verifyRegistrationResponse as any).mockResolvedValue({ verified: false });
    await expect(setUp().verifyRegistration('user-1', fromPartial({ id: 'cred-1' }), 'reg-challenge')).rejects.toThrow(
      'Passkey registration verification failed',
    );
  });

  it('generates authentication options for discoverable credentials', async () => {
    const { generateAuthenticationOptions } = await import('@simplewebauthn/server');
    const options = await setUp().generateAuthenticationOptions();
    expect(options.challenge).toEqual('auth-challenge');
    expect(generateAuthenticationOptions).toHaveBeenCalledWith(expect.objectContaining({ rpID: 'localhost' }));
    expect(generateAuthenticationOptions).toHaveBeenCalledWith(
      expect.objectContaining({ userVerification: 'preferred' }),
    );
  });

  it('verifies authentication and returns session data', async () => {
    const { verifyAuthenticationResponse } = await import('@simplewebauthn/server');
    const credential = {
      credentialId: 'cred-1',
      publicKey: Buffer.from([1, 2, 3]).toString('base64url'),
      counter: 1,
      transports: ['internal'],
      user: {
        publicId: 'user-1',
        displayName: 'Alice',
        role: 'admin',
        username: 'alice',
        tempPassword: false,
      },
    };
    findByCredentialId.mockResolvedValue(credential);
    (verifyAuthenticationResponse as any).mockResolvedValue({
      verified: true,
      authenticationInfo: { newCounter: 2 },
    });

    const session = await setUp().verifyAuthentication(fromPartial({ id: 'cred-1' }), 'auth-challenge');
    expect(session).toEqual({
      publicId: 'user-1',
      displayName: 'Alice',
      role: 'admin',
      username: 'alice',
      tempPassword: false,
    });
    expect(credential.counter).toEqual(2);
    expect(flush).toHaveBeenCalled();
    expect(verifyAuthenticationResponse).toHaveBeenCalledWith(
      expect.objectContaining({ requireUserVerification: false }),
    );
  });

  it('throws when passkey is unknown during authentication', async () => {
    findByCredentialId.mockResolvedValue(null);
    await expect(setUp().verifyAuthentication(fromPartial({ id: 'missing' }), 'auth-challenge')).rejects.toBeInstanceOf(
      NotFoundError,
    );
  });

  it('deletes a credential owned by the user', async () => {
    deleteByPublicIdForUser.mockResolvedValue(1);
    await setUp().deleteCredential('user-1', 'pk-1');
    expect(deleteByPublicIdForUser).toHaveBeenCalledWith('pk-1', 'user-1');
  });

  it('throws when deleting a missing credential', async () => {
    deleteByPublicIdForUser.mockResolvedValue(0);
    await expect(setUp().deleteCredential('user-1', 'pk-missing')).rejects.toBeInstanceOf(NotFoundError);
  });

  describe('isPasswordLoginDisabledForUsername', () => {
    it('is true for admin when admin has at least one passkey', async () => {
      findUserByUsername.mockResolvedValueOnce({ publicId: 'admin-1', username: 'admin' });
      findByUserPublicId.mockResolvedValueOnce([{ publicId: 'pk-1' }]);

      await expect(setUp().isPasswordLoginDisabledForUsername('admin')).resolves.toBe(true);
      expect(findUserByUsername).toHaveBeenCalledWith('admin');
      expect(findByUserPublicId).toHaveBeenCalledWith('admin-1');
    });

    it('is false for admin when admin has no passkeys', async () => {
      findUserByUsername.mockResolvedValueOnce({ publicId: 'admin-1', username: 'admin' });
      findByUserPublicId.mockResolvedValueOnce([]);

      await expect(setUp().isPasswordLoginDisabledForUsername('admin')).resolves.toBe(false);
    });

    it('is false when admin does not exist', async () => {
      findUserByUsername.mockResolvedValueOnce(null);

      await expect(setUp().isPasswordLoginDisabledForUsername('admin')).resolves.toBe(false);
      expect(findByUserPublicId).not.toHaveBeenCalled();
    });

    it('is false for other users even if they have passkeys', async () => {
      await expect(setUp().isPasswordLoginDisabledForUsername('yu')).resolves.toBe(false);
      expect(findUserByUsername).not.toHaveBeenCalled();
    });

    it('is false when a case-insensitive lookup resolves to a differently-cased username', async () => {
      findUserByUsername.mockResolvedValueOnce({ publicId: 'admin-2', username: 'Admin' });

      await expect(setUp().isPasswordLoginDisabledForUsername('Admin')).resolves.toBe(false);
      expect(findByUserPublicId).not.toHaveBeenCalled();
    });
  });
});
