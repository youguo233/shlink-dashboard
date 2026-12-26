import { EntitySchema } from '@mikro-orm/core';
import { BaseEntity, idColumnSchema } from './Base';

export class LinkGateIpWhitelist extends BaseEntity {
  cidr!: string;
  note!: string;
  createdAt!: Date;
}

export const LinkGateIpWhitelistSchema = new EntitySchema({
  class: LinkGateIpWhitelist,
  tableName: 'link_gate_ip_whitelist',
  properties: {
    id: idColumnSchema,
    cidr: { type: 'string', length: 64, unique: true },
    note: { type: 'string', length: 255, onCreate: () => '' },
    createdAt: { name: 'created_at', type: 'datetime', onCreate: () => new Date() },
  },
});

export class LinkGateBypassToken extends BaseEntity {
  tokenHash!: string;
  tokenPrefix!: string;
  label!: string;
  createdAt!: Date;
}

export const LinkGateBypassTokenSchema = new EntitySchema({
  class: LinkGateBypassToken,
  tableName: 'link_gate_bypass_tokens',
  properties: {
    id: idColumnSchema,
    tokenHash: { type: 'string', name: 'token_hash', length: 64, unique: true },
    tokenPrefix: { type: 'string', name: 'token_prefix', length: 12, onCreate: () => '' },
    label: { type: 'string', length: 255, onCreate: () => '' },
    createdAt: { name: 'created_at', type: 'datetime', onCreate: () => new Date() },
  },
});

export class LinkGateTempWhitelist extends BaseEntity {
  scopeKey!: string;
  clientIp!: string;
  shortCode!: string | null;
  expiresAt!: Date;
  createdAt!: Date;
  remainingAttempts!: number;
  unlockId!: string | null;
}

export const LinkGateTempWhitelistSchema = new EntitySchema({
  class: LinkGateTempWhitelist,
  tableName: 'link_gate_temp_whitelist',
  properties: {
    id: idColumnSchema,
    scopeKey: { type: 'string', name: 'scope_key', length: 320, unique: true },
    clientIp: { type: 'string', name: 'client_ip', length: 64 },
    shortCode: { type: 'string', name: 'short_code', length: 255, nullable: true },
    expiresAt: { name: 'expires_at', type: 'datetime' },
    createdAt: { name: 'created_at', type: 'datetime', onCreate: () => new Date() },
    remainingAttempts: { name: 'remaining_attempts', type: 'integer', default: 3 },
    unlockId: { name: 'unlock_id', type: 'string', length: 64, nullable: true },
  },
});
