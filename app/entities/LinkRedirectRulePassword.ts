import { EntitySchema } from '@mikro-orm/core';
import { BaseEntity, idColumnSchema } from './Base';

export type RedirectRulePasswordAction = 'require_password' | 'bypass_link_password';

export class LinkRedirectRulePassword extends BaseEntity {
  shortCode!: string;
  rulePriority!: number;
  action!: RedirectRulePasswordAction;
  passwordHash!: string | null;
  hint!: string | null;
  enabled!: boolean;
  updatedAt!: Date;
}

export const LinkRedirectRulePasswordSchema = new EntitySchema({
  class: LinkRedirectRulePassword,
  tableName: 'link_redirect_rule_passwords',
  uniques: [{ properties: ['shortCode', 'rulePriority'] }],
  properties: {
    id: idColumnSchema,
    shortCode: {
      type: 'string',
      name: 'short_code',
      length: 255,
    },
    rulePriority: {
      type: 'integer',
      name: 'rule_priority',
    },
    action: {
      type: 'string',
      length: 32,
      onCreate: () => 'require_password',
    },
    passwordHash: {
      type: 'text',
      name: 'password_hash',
      nullable: true,
    },
    hint: {
      type: 'string',
      length: 255,
      nullable: true,
    },
    enabled: {
      type: 'boolean',
      onCreate: () => true,
    },
    updatedAt: {
      name: 'updated_at',
      type: 'datetime',
      onCreate: () => new Date(),
      onUpdate: () => new Date(),
    },
  },
});
