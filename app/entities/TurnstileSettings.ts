import { EntitySchema } from '@mikro-orm/core';
import { BaseEntity, idColumnSchema } from './Base';

/**
 * Singleton-style global Cloudflare Turnstile settings for password login.
 * Not per-user; configured by admins only.
 */
export class TurnstileSettings extends BaseEntity {
  enabled!: boolean;
  siteKey!: string;
  secretKey!: string;
  updatedAt!: Date;
}

export const TurnstileSettingsSchema = new EntitySchema({
  class: TurnstileSettings,
  tableName: 'turnstile_settings',
  properties: {
    id: idColumnSchema,
    enabled: {
      type: 'boolean',
      onCreate: () => false,
    },
    siteKey: {
      type: 'string',
      name: 'site_key',
      length: 255,
      onCreate: () => '',
    },
    secretKey: {
      type: 'text',
      name: 'secret_key',
      onCreate: () => '',
    },
    updatedAt: {
      name: 'updated_at',
      type: 'datetime',
      onCreate: () => new Date(),
      onUpdate: () => new Date(),
    },
  },
});
