import { EntitySchema, ReferenceKind } from '@mikro-orm/core';
import { PasskeysRepository } from '../passkeys/PasskeysRepository.server';
import { BaseEntity, idColumnSchema } from './Base';
import { User } from './User';

export class WebAuthnCredential extends BaseEntity {
  publicId!: string;
  credentialId!: string;
  publicKey!: string;
  counter!: number;
  transports!: string[] | null;
  name!: string;
  createdAt!: Date;
  lastUsedAt!: Date | null;
  user!: User;
}

export type PlainWebAuthnCredential = Omit<WebAuthnCredential, 'user' | 'publicKey'>;

export const WebAuthnCredentialSchema = new EntitySchema({
  class: WebAuthnCredential,
  tableName: 'webauthn_credentials',
  repository: () => PasskeysRepository,
  properties: {
    id: idColumnSchema,
    publicId: {
      type: 'string',
      name: 'public_id',
      unique: true,
    },
    credentialId: {
      type: 'string',
      name: 'credential_id',
      unique: true,
      length: 512,
    },
    publicKey: {
      type: 'text',
      name: 'public_key',
    },
    counter: {
      type: 'number',
    },
    transports: {
      type: 'json',
      nullable: true,
    },
    name: {
      type: 'string',
      length: 255,
    },
    createdAt: {
      name: 'created_at',
      type: 'datetime',
      onCreate: () => new Date(),
    },
    lastUsedAt: {
      name: 'last_used_at',
      type: 'datetime',
      nullable: true,
    },
    user: {
      kind: ReferenceKind.MANY_TO_ONE,
      entity: () => User,
      joinColumn: 'user_id',
    },
  },
});
