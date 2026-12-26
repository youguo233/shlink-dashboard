import type { EntityManager } from '@mikro-orm/core';
import type { ConditionSource, GateCondition, GateMode, MatchLogic } from '../../gate/conditions';
import { hashLinkPassword } from '../../gate/password';
import { LinkGateRiskState } from '../entities/LinkGateRiskState';
import { LinkPasswordRule } from '../entities/LinkPasswordRule';

export type LinkPasswordRuleView = {
  id: string;
  shortCode: string;
  enabled: boolean;
  mode: GateMode;
  conditionSource: ConditionSource;
  matchLogic: MatchLogic;
  conditions: GateCondition[];
  shlinkRulePriority: number | null;
  hint: string;
  updatedAt: string;
};

export type ActiveLockoutView = {
  clientIp: string;
  shortCode: string | null;
  failCount: number;
  lockedUntil: string;
  kind: 'ip' | 'distributed';
};

export type SaveLinkPasswordRuleInput = {
  id?: string;
  shortCode: string;
  password?: string;
  enabled: boolean;
  mode: GateMode;
  conditionSource: ConditionSource;
  matchLogic: MatchLogic;
  conditions: GateCondition[];
  shlinkRulePriority: number | null;
  hint: string;
};

export class LinkPasswordValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'LinkPasswordValidationError';
  }
}

const VALID_MODES: Set<string> = new Set(['always', 'require_on_match', 'bypass_on_match']);
const VALID_SOURCES: Set<string> = new Set(['none', 'custom', 'shlink_rule']);
const VALID_LOGIC: Set<string> = new Set(['all', 'any']);

function toRuleView(rule: LinkPasswordRule): LinkPasswordRuleView {
  let conditions: GateCondition[] = [];
  try {
    const parsed = JSON.parse(rule.conditionsJson || '[]');
    if (Array.isArray(parsed)) {
      conditions = parsed;
    }
  } catch {
    conditions = [];
  }
  return {
    id: rule.id,
    shortCode: rule.shortCode,
    enabled: rule.enabled,
    mode: rule.mode,
    conditionSource: rule.conditionSource,
    matchLogic: rule.matchLogic,
    conditions,
    shlinkRulePriority: rule.shlinkRulePriority,
    hint: rule.hint,
    updatedAt: rule.updatedAt.toISOString(),
  };
}

export class LinkPasswordsService {
  readonly #em: EntityManager;

  constructor(em: EntityManager) {
    this.#em = em;
  }

  async listRules(): Promise<LinkPasswordRuleView[]> {
    const rules = await this.#em.find(LinkPasswordRule, {}, { orderBy: { updatedAt: 'DESC' } });
    return rules.map(toRuleView);
  }

  async listActiveLockouts(now: Date = new Date()): Promise<ActiveLockoutView[]> {
    const rows = await this.#em.find(
      LinkGateRiskState,
      { lockedUntil: { $gt: now } },
      { orderBy: { lockedUntil: 'DESC' } },
    );
    return rows
      .filter((r) => r.lockedUntil !== null)
      .map((r) => ({
        clientIp: r.clientIp,
        shortCode: r.shortCode,
        failCount: r.failCount,
        lockedUntil: r.lockedUntil!.toISOString(),
        kind: r.clientIp === '__all__' ? ('distributed' as const) : ('ip' as const),
      }));
  }

  async saveRule(input: SaveLinkPasswordRuleInput): Promise<LinkPasswordRuleView> {
    const shortCode = input.shortCode.trim().replace(/^\/+|\/+$/g, '');
    if (!shortCode || shortCode.includes('/')) {
      throw new LinkPasswordValidationError('Short code is required and must be a single path segment.');
    }
    if (!VALID_MODES.has(input.mode)) {
      throw new LinkPasswordValidationError('Invalid protection mode.');
    }

    const conditionSource: ConditionSource =
      input.mode === 'always'
        ? 'none'
        : VALID_SOURCES.has(input.conditionSource) && input.conditionSource !== 'none'
          ? input.conditionSource
          : 'custom';
    const matchLogic: MatchLogic = VALID_LOGIC.has(input.matchLogic) ? input.matchLogic : 'all';

    const cleanedConditions =
      conditionSource === 'custom'
        ? input.conditions
            .map((c) => ({
              type: c.type,
              matchKey: c.matchKey?.trim() || undefined,
              matchValue: (c.matchValue ?? '').trim(),
            }))
            .filter((c) => c.matchValue.length > 0 || (c.type === 'any-value-query-param' && Boolean(c.matchKey)))
        : [];

    if (input.mode !== 'always' && conditionSource === 'custom' && cleanedConditions.length === 0) {
      throw new LinkPasswordValidationError('At least one condition is required for conditional custom rules.');
    }

    const shlinkRulePriority =
      conditionSource === 'shlink_rule' && input.shlinkRulePriority !== null && Number.isInteger(input.shlinkRulePriority) && input.shlinkRulePriority >= 0
        ? input.shlinkRulePriority
        : conditionSource === 'shlink_rule'
          ? 0
          : null;

    const password = input.password?.trim() ?? '';
    const hint = input.hint.trim().slice(0, 255);
    const now = new Date();

    let rule: LinkPasswordRule | null = null;
    if (input.id) {
      rule = await this.#em.findOne(LinkPasswordRule, { id: input.id });
    }
    if (!rule) {
      rule = await this.#em.findOne(LinkPasswordRule, { shortCode });
    }

    if (rule) {
      if (rule.shortCode !== shortCode) {
        const conflict = await this.#em.findOne(LinkPasswordRule, { shortCode });
        if (conflict && conflict.id !== rule.id) {
          throw new LinkPasswordValidationError(`A password rule already exists for "${shortCode}".`);
        }
        rule.shortCode = shortCode;
      }
      if (password) {
        rule.passwordHash = hashLinkPassword(password);
      }
      rule.enabled = input.enabled;
      rule.mode = input.mode;
      rule.conditionSource = conditionSource;
      rule.matchLogic = matchLogic;
      rule.conditionsJson = JSON.stringify(cleanedConditions);
      rule.shlinkRulePriority = shlinkRulePriority;
      rule.hint = hint;
      rule.updatedAt = now;
      await this.#em.flush();
      return toRuleView(rule);
    }

    if (!password) {
      throw new LinkPasswordValidationError('Password is required when creating a new rule.');
    }

    const created = this.#em.create(LinkPasswordRule, {
      shortCode,
      enabled: input.enabled,
      passwordHash: hashLinkPassword(password),
      mode: input.mode,
      conditionSource,
      matchLogic,
      conditionsJson: JSON.stringify(cleanedConditions),
      shlinkRulePriority,
      hint,
      createdAt: now,
      updatedAt: now,
    });
    await this.#em.persist(created).flush();
    return toRuleView(created);
  }

  async toggleRule(id: string, enabled: boolean): Promise<void> {
    const rule = await this.#em.findOne(LinkPasswordRule, { id });
    if (!rule) {
      throw new LinkPasswordValidationError('Rule not found.');
    }
    rule.enabled = enabled;
    rule.updatedAt = new Date();
    await this.#em.flush();
  }

  async deleteRule(id: string): Promise<void> {
    const rule = await this.#em.findOne(LinkPasswordRule, { id });
    if (rule) {
      await this.#em.remove(rule).flush();
    }
  }

  async unlockIp(clientIp: string): Promise<number> {
    const ip = clientIp.trim();
    if (!ip || ip === '__all__') return 0;
    return this.#em.nativeDelete(LinkGateRiskState, { clientIp: ip });
  }

  async clearLinkLevelLock(shortCode: string): Promise<number> {
    const code = shortCode.trim();
    if (!code) return 0;
    return this.#em.nativeDelete(LinkGateRiskState, { clientIp: '__all__', shortCode: code });
  }
}
