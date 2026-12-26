import { EntitySchema } from '@mikro-orm/core';
import { BaseEntity, idColumnSchema } from './Base';

export class LinkGateRiskState extends BaseEntity {
  scopeKey!: string;
  clientIp!: string;
  shortCode!: string | null;
  failCount!: number;
  windowStartedAt!: Date;
  lockedUntil!: Date | null;
  updatedAt!: Date;
}

export const LinkGateRiskStateSchema = new EntitySchema({
  class: LinkGateRiskState,
  tableName: 'link_gate_risk_state',
  properties: {
    id: idColumnSchema,
    scopeKey: {
      type: 'string',
      name: 'scope_key',
      length: 300,
      unique: true,
    },
    clientIp: {
      type: 'string',
      name: 'client_ip',
      length: 64,
    },
    shortCode: {
      type: 'string',
      name: 'short_code',
      length: 255,
      nullable: true,
    },
    failCount: {
      type: 'integer',
      name: 'fail_count',
      onCreate: () => 0,
    },
    windowStartedAt: {
      name: 'window_started_at',
      type: 'datetime',
      onCreate: () => new Date(),
    },
    lockedUntil: {
      name: 'locked_until',
      type: 'datetime',
      nullable: true,
    },
    updatedAt: {
      name: 'updated_at',
      type: 'datetime',
      onCreate: () => new Date(),
      onUpdate: () => new Date(),
    },
  },
});
