import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import type {
  AuthenticationResponseJSON,
  AuthenticatorTransport,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { isoBase64URL } from '@simplewebauthn/server/helpers';
import type { SessionData } from '../auth/session-context';
import type { PlainWebAuthnCredential } from '../entities/WebAuthnCredential';
import type { UsersService } from '../users/UsersService.server';
import { NotFoundError } from '../validation/NotFoundError.server';
import { getPasskeyConfig } from './passkey-config.server';
import type { PasskeysRepository } from './PasskeysRepository.server';

/** The only account that is restricted to passkey login once it has a passkey registered. */
export const PASSKEY_ONLY_USERNAME = 'admin';

export type PasskeyListItem = Pick<
  PlainWebAuthnCredential,
  'publicId' | 'name' | 'createdAt' | 'lastUsedAt' | 'transports'
>;

function toListItem(credential: {
  publicId: string;
  name: string;
  createdAt: Date;
  lastUsedAt: Date | null;
  transports: string[] | null;
}): PasskeyListItem {
  return {
    publicId: credential.publicId,
    name: credential.name,
    createdAt: credential.createdAt,
    lastUsedAt: credential.lastUsedAt,
    transports: credential.transports,
  };
}

export class PasskeysService {
  readonly #passkeysRepository: PasskeysRepository;
  readonly #usersService: UsersService;

  constructor(passkeysRepository: PasskeysRepository, usersService: UsersService) {
    this.#passkeysRepository = passkeysRepository;
    this.#usersService = usersService;
  }

  async listForUser(userPublicId: string): Promise<PasskeyListItem[]> {
    const credentials = await this.#passkeysRepository.findByUserPublicId(userPublicId);
    return credentials.map(toListItem);
  }

  /**
   * Whether password login must be refused for this username because the account may only sign in with a passkey.
   * Only the account whose stored username is exactly "admin" is affected, and only while it has at least one passkey.
   * The password is never checked here.
   */
  async isPasswordLoginDisabledForUsername(username: string): Promise<boolean> {
    // Cheap pre-filter; the stored username is checked exactly below in case the DB collation is case-insensitive
    if (username.toLowerCase() !== PASSKEY_ONLY_USERNAME) {
      return false;
    }

    const user = await this.#usersService.findUserByUsername(username);
    if (!user || user.username !== PASSKEY_ONLY_USERNAME) {
      return false;
    }

    const credentials = await this.#passkeysRepository.findByUserPublicId(user.publicId);
    return credentials.length > 0;
  }

  async generateRegistrationOptionsForUser(userPublicId: string) {
    const user = await this.#usersService.getUserById(userPublicId);
    const existing = await this.#passkeysRepository.findByUserPublicId(userPublicId);
    const { rpName, rpID } = getPasskeyConfig();

    const options = await generateRegistrationOptions({
      rpName,
      rpID,
      userName: user.username,
      userDisplayName: user.displayName ?? user.username,
      userID: new TextEncoder().encode(user.publicId),
      attestationType: 'none',
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'preferred',
      },
      excludeCredentials: existing.map((credential) => ({
        id: credential.credentialId,
        transports: (credential.transports ?? undefined) as AuthenticatorTransport[] | undefined,
      })),
    });

    return options;
  }

  async verifyRegistration(
    userPublicId: string,
    response: RegistrationResponseJSON,
    expectedChallenge: string,
    name?: string,
  ): Promise<PasskeyListItem> {
    const { origin, rpID } = getPasskeyConfig();
    const verification = await verifyRegistrationResponse({
      response,
      expectedChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: false,
    });

    if (!verification.verified || !verification.registrationInfo) {
      throw new Error('Passkey registration verification failed');
    }

    const { credential, credentialDeviceType, credentialBackedUp } = verification.registrationInfo;
    const user = await this.#usersService.getUserById(userPublicId);
    const credentialName = name?.trim() || `${credentialDeviceType}${credentialBackedUp ? ' (synced)' : ''} passkey`;

    const created = await this.#passkeysRepository.createCredential({
      credentialId: credential.id,
      publicKey: isoBase64URL.fromBuffer(credential.publicKey),
      counter: credential.counter,
      transports: credential.transports ? [...credential.transports] : null,
      name: credentialName.slice(0, 255),
      user,
    });

    return toListItem(created);
  }

  async generateAuthenticationOptions() {
    const { rpID } = getPasskeyConfig();

    // Empty allowCredentials enables discoverable / username-less passkey login
    return generateAuthenticationOptions({
      rpID,
      userVerification: 'preferred',
    });
  }

  async verifyAuthentication(response: AuthenticationResponseJSON, expectedChallenge: string): Promise<SessionData> {
    const credential = await this.#passkeysRepository.findByCredentialId(response.id);
    if (!credential) {
      throw new NotFoundError('Passkey not found');
    }

    const { origin, rpID } = getPasskeyConfig();
    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: false,
      credential: {
        id: credential.credentialId,
        publicKey: isoBase64URL.toBuffer(credential.publicKey),
        counter: Number(credential.counter),
        transports: (credential.transports ?? undefined) as AuthenticatorTransport[] | undefined,
      },
    });

    if (!verification.verified) {
      throw new Error('Passkey authentication verification failed');
    }

    credential.counter = verification.authenticationInfo.newCounter;
    credential.lastUsedAt = new Date();
    await this.#passkeysRepository.flush();

    const { user } = credential;
    return {
      publicId: user.publicId,
      displayName: user.displayName,
      role: user.role,
      username: user.username,
      tempPassword: user.tempPassword,
    };
  }

  async deleteCredential(userPublicId: string, credentialPublicId: string): Promise<void> {
    const deleted = await this.#passkeysRepository.deleteByPublicIdForUser(credentialPublicId, userPublicId);
    if (deleted === 0) {
      throw new NotFoundError(`Passkey not found with public id ${credentialPublicId}`);
    }
  }
}
