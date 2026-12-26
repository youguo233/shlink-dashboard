import type { EntityManager } from '@mikro-orm/core';
import type { ConditionSource, GateCondition, GateMode, MatchLogic } from '../../gate/conditions';
import { randomBytes } from 'node:crypto';
import { hashBypassToken } from '../../gate/db';
import { matchIpPattern } from '../../gate/conditions';
import { hashLinkPassword } from '../../gate/password';
import { LinkGateBypassToken, LinkGateIpWhitelist } from '../entities/LinkGateWhitelist';
import { LinkGateRiskState } from '../entities/LinkGateRiskState';
import { LinkPasswordRule } from '../entities/LinkPasswordRule';
import type { RedirectRulePasswordAction } from '../entities/LinkRedirectRulePassword';
import { LinkRedirectRulePassword } from '../entities/LinkRedirectRulePassword';

export type RedirectRulePasswordView = {
  rulePriority: number;
  action: RedirectRulePasswordAction;
  hasPassword: boolean;
  hint: string;
  enabled: boolean;
};

export type SyncRedirectRulePasswordItem = {
  rulePriority: number;
  action: RedirectRulePasswordAction;
  password?: string;
  keepExistingFromPriority?: number | null;
  hint?: string;
  enabled?: boolean;
};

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

  async getRuleByShortCode(shortCode: string): Promise<LinkPasswordRuleView | null> {
    const normalized = shortCode.trim().replace(/^\/+|\/+$/g, '');
    if (!normalized) return null;
    const rule = await this.#em.findOne(LinkPasswordRule, { shortCode: normalized });
    return rule ? toRuleView(rule) : null;
  }

  async deleteRuleByShortCode(shortCode: string): Promise<void> {
    const normalized = shortCode.trim().replace(/^\/+|\/+$/g, '');
    if (!normalized) return;
    const rule = await this.#em.findOne(LinkPasswordRule, { shortCode: normalized });
    if (rule) {
      await this.#em.remove(rule).flush();
    }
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

  async listIpWhitelist(): Promise<Array<{ id: string; cidr: string; note: string }>> {
    const rows = await this.#em.find(LinkGateIpWhitelist, {}, { orderBy: { createdAt: 'DESC' } });
    return rows.map((r) => ({ id: r.id, cidr: r.cidr, note: r.note }));
  }

  async addIpWhitelist(cidrRaw: string, noteRaw: string): Promise<void> {
    const cidr = cidrRaw.trim();
    if (!cidr) throw new LinkPasswordValidationError('IP or CIDR is required.');
    // Validate by matching the pattern against itself when it is a concrete address,
    // and reject obviously invalid values.
    const probe = cidr.includes('/') ? cidr.split('/')[0] : cidr.replace(/\*/g, '0');
    if (!matchIpPattern(probe, cidr) && !/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(cidr)) {
      throw new LinkPasswordValidationError('Enter a valid IP address or CIDR.');
    }
    const existing = await this.#em.findOne(LinkGateIpWhitelist, { cidr });
    if (existing) throw new LinkPasswordValidationError('This IP or CIDR is already whitelisted.');
    const row = this.#em.create(LinkGateIpWhitelist, {
      cidr,
      note: noteRaw.trim().slice(0, 255),
      createdAt: new Date(),
    });
    await this.#em.persist(row).flush();
  }

  async deleteIpWhitelist(id: string): Promise<void> {
    const row = await this.#em.findOne(LinkGateIpWhitelist, { id });
    if (row) await this.#em.remove(row).flush();
  }

  async listBypassTokens(): Promise<Array<{ id: string; tokenPrefix: string; label: string; createdAt: string }>> {
    const rows = await this.#em.find(LinkGateBypassToken, {}, { orderBy: { createdAt: 'DESC' } });
    return rows.map((r) => ({
      id: r.id,
      tokenPrefix: r.tokenPrefix,
      label: r.label,
      createdAt: r.createdAt.toISOString(),
    }));
  }

  async createBypassToken(labelRaw: string, providedToken?: string): Promise<string> {
    const token = providedToken?.trim() || randomBytes(24).toString('base64url');
    if (token.length < 16) {
      throw new LinkPasswordValidationError('Bypass token must be at least 16 characters.');
    }
    const tokenHash = hashBypassToken(token);
    const existing = await this.#em.findOne(LinkGateBypassToken, { tokenHash });
    if (existing) throw new LinkPasswordValidationError('This bypass token already exists.');
    const row = this.#em.create(LinkGateBypassToken, {
      tokenHash,
      tokenPrefix: token.slice(0, 6),
      label: labelRaw.trim().slice(0, 255),
      createdAt: new Date(),
    });
    await this.#em.persist(row).flush();
    return token;
  }

  async deleteBypassToken(id: string): Promise<void> {
    const row = await this.#em.findOne(LinkGateBypassToken, { id });
    if (row) await this.#em.remove(row).flush();
  }

  async clearLinkLevelLock(shortCode: string): Promise<number> {
    const code = shortCode.trim();
    if (!code) return 0;
    return this.#em.nativeDelete(LinkGateRiskState, { clientIp: '__all__', shortCode: code });
  }

  async listRedirectRulePasswords(shortCode: string): Promise<RedirectRulePasswordView[]> {
    const normalized = shortCode.trim().replace(/^\/+|\/+$/g, '');
    if (!normalized) return [];
    const rows = await this.#em.find(
      LinkRedirectRulePassword,
      { shortCode: normalized },
      { orderBy: { rulePriority: 'ASC' } },
    );
    return rows.map((row) => ({
      rulePriority: row.rulePriority,
      action: row.action,
      hasPassword: Boolean(row.passwordHash),
      hint: row.hint ?? '',
      enabled: row.enabled,
    }));
  }

  async syncRedirectRulePasswords(
    shortCodeRaw: string,
    items: SyncRedirectRulePasswordItem[],
  ): Promise<RedirectRulePasswordView[]> {
    const shortCode = shortCodeRaw.trim().replace(/^\/+|\/+$/g, '');
    if (!shortCode || shortCode.includes('/')) {
      throw new LinkPasswordValidationError('Invalid short code.');
    }

    const existingRows = await this.#em.find(LinkRedirectRulePassword, { shortCode });
    const existingByPriority = new Map<number, LinkRedirectRulePassword>();
    for (const row of existingRows) {
      existingByPriority.set(row.rulePriority, row);
    }

    const seenPriorities = new Set<number>();
    const resolved: Array<{
      rulePriority: number;
      action: RedirectRulePasswordAction;
      passwordHash: string | null;
      hint: string | null;
      enabled: boolean;
    }> = [];

    for (const item of items) {
      const priority = Number(item.rulePriority);
      if (!Number.isInteger(priority) || priority < 1) {
        throw new LinkPasswordValidationError('Rule priority must be a positive integer.');
      }
      if (seenPriorities.has(priority)) {
        throw new LinkPasswordValidationError(`Duplicate rule priority: ${priority}.`);
      }
      seenPriorities.add(priority);

      const action = item.action;
      if (action !== 'require_password' && action !== 'bypass_link_password') {
        throw new LinkPasswordValidationError(`Invalid rule password action: ${String(action)}.`);
      }

      const enabled = item.enabled !== false;
      const hint = (item.hint ?? '').trim().slice(0, 255) || null;

      let passwordHash: string | null = null;
      if (action === 'require_password') {
        const rawPwd = typeof item.password === 'string' ? item.password : '';
        if (rawPwd.trim()) {
          passwordHash = hashLinkPassword(rawPwd);
        } else {
          const sourcePriority =
            typeof item.keepExistingFromPriority === 'number' && Number.isInteger(item.keepExistingFromPriority)
              ? item.keepExistingFromPriority
              : priority;
          const prev = existingByPriority.get(sourcePriority);
          if (!prev?.passwordHash) {
            throw new LinkPasswordValidationError(`Rule #${priority} requires a password.`);
          }
          passwordHash = prev.passwordHash;
        }
      }

      resolved.push({
        rulePriority: priority,
        action,
        passwordHash,
        hint: action === 'require_password' ? hint : null,
        enabled,
      });
    }

    resolved.sort((a, b) => a.rulePriority - b.rulePriority);

    if (existingRows.length > 0) {
      for (const row of existingRows) {
        this.#em.remove(row);
      }
      await this.#em.flush();
    }

    const now = new Date();
    const createdRows: LinkRedirectRulePassword[] = [];
    for (const entry of resolved) {
      const created = this.#em.create(LinkRedirectRulePassword, {
        shortCode,
        rulePriority: entry.rulePriority,
        action: entry.action,
        passwordHash: entry.passwordHash,
        hint: entry.hint,
        enabled: entry.enabled,
        updatedAt: now,
      });
      this.#em.persist(created);
      createdRows.push(created);
    }

    if (createdRows.length > 0) {
      await this.#em.flush();
    }

    return createdRows.map((row) => ({
      rulePriority: row.rulePriority,
      action: row.action,
      hasPassword: Boolean(row.passwordHash),
      hint: row.hint ?? '',
      enabled: row.enabled,
    }));
  }
}
