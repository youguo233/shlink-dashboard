import { EntitySchema } from '@mikro-orm/core';
import type { ConditionSource, GateMode, MatchLogic } from '../../gate/conditions';
import { BaseEntity, idColumnSchema } from './Base';

export class LinkPasswordRule extends BaseEntity {
  shortCode!: string;
  enabled!: boolean;
  passwordHash!: string;
  mode!: GateMode;
  conditionSource!: ConditionSource;
  matchLogic!: MatchLogic;
  conditionsJson!: string;
  shlinkRulePriority!: number | null;
  hint!: string;
  createdAt!: Date;
  updatedAt!: Date;
}

export const LinkPasswordRuleSchema = new EntitySchema({
  class: LinkPasswordRule,
  tableName: 'link_password_rules',
  properties: {
    id: idColumnSchema,
    shortCode: {
      type: 'string',
      name: 'short_code',
      length: 255,
      unique: true,
    },
    enabled: {
      type: 'boolean',
      onCreate: () => true,
    },
    passwordHash: {
      type: 'text',
      name: 'password_hash',
    },
    mode: {
      type: 'string',
      length: 32,
      onCreate: () => 'always',
    },
    conditionSource: {
      type: 'string',
      name: 'condition_source',
      length: 32,
      onCreate: () => 'none',
    },
    matchLogic: {
      type: 'string',
      name: 'match_logic',
      length: 16,
      onCreate: () => 'all',
    },
    conditionsJson: {
      type: 'text',
      name: 'conditions_json',
      onCreate: () => '[]',
    },
    shlinkRulePriority: {
      type: 'integer',
      name: 'shlink_rule_priority',
      nullable: true,
    },
    hint: {
      type: 'string',
      length: 255,
      onCreate: () => '',
    },
    createdAt: {
      name: 'created_at',
      type: 'datetime',
      onCreate: () => new Date(),
    },
    updatedAt: {
      name: 'updated_at',
      type: 'datetime',
      onCreate: () => new Date(),
      onUpdate: () => new Date(),
    },
  },
});
