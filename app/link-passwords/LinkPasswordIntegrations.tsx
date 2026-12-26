import {
  Button,
  LabelledInput,
  LabelledRevealablePasswordInput,
  SimpleCard,
} from '@shlinkio/shlink-frontend-kit';
import type { FC, RefObject } from 'react';
import { useCallback, useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { useLocation } from 'react-router';
import type {
  ConditionSource,
  GateCondition,
  GateConditionType,
  GateMode,
  MatchLogic,
} from '../../gate/conditions';
import type {
  LinkPasswordRuleView,
  RedirectRulePasswordView,
  SyncRedirectRulePasswordItem,
} from './LinkPasswordsService.server';

export type RulePasswordDraft = {
  action: 'require_password' | 'bypass_link_password';
  hasExistingPassword?: boolean;
  sourcePriority?: number | null;
  password?: string;
  hint?: string;
};

type RulePasswordSlotElement = HTMLElement & {
  __hiyygPwd?: RulePasswordDraft | null;
  __hiyygSetPwd?: (next: RulePasswordDraft | null) => void;
};

export async function fetchRedirectRulePasswords(
  serverId: string,
  shortCode: string,
): Promise<RedirectRulePasswordView[]> {
  const res = await fetch(
    `/server/${encodeURIComponent(serverId)}/link-passwords?shortCode=${encodeURIComponent(shortCode)}`,
    { credentials: 'same-origin' },
  );
  if (!res.ok) return [];
  const data = (await res.json()) as { redirectRulePasswords?: RedirectRulePasswordView[] };
  return Array.isArray(data.redirectRulePasswords) ? data.redirectRulePasswords : [];
}

export async function syncRedirectRulePasswords(
  serverId: string,
  shortCode: string,
  rules: SyncRedirectRulePasswordItem[],
): Promise<RedirectRulePasswordView[]> {
  const res = await fetch(`/server/${encodeURIComponent(serverId)}/link-passwords`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      intent: 'sync-redirect-rule-passwords',
      shortCode,
      rules,
    }),
  });
  const data = (await res.json()) as {
    ok?: boolean;
    redirectRulePasswords?: RedirectRulePasswordView[];
    error?: string;
  };
  if (!res.ok || !data.ok) {
    throw new Error(data.error || 'Failed to save redirect rule passwords.');
  }
  return Array.isArray(data.redirectRulePasswords) ? data.redirectRulePasswords : [];
}

export type RedirectRuleSummary = {
  priority: number;
  longUrl: string;
  summary: string;
};

export type PendingCreatePasswordConfig = {
  enabled: boolean;
  password: string;
  hint: string;
  mode: GateMode;
  conditionSource: ConditionSource;
  matchLogic: MatchLogic;
  conditions: GateCondition[];
};

const CONDITION_TYPE_OPTIONS: Array<{
  value: GateConditionType;
  label: string;
  needsKey?: boolean;
  placeholder: string;
}> = [
  { value: 'geolocation-country-code', label: 'Country code (GeoIP)', placeholder: 'e.g. CN or CN,US' },
  { value: 'geolocation-city-name', label: 'City name (GeoIP)', placeholder: 'e.g. Beijing' },
  { value: 'ip-address', label: 'IP / CIDR / Wildcard', placeholder: 'e.g. 1.2.3.4, 10.0.0.0/8' },
  { value: 'device', label: 'Device', placeholder: 'desktop / mobile / ios / android / macos' },
  { value: 'user-agent', label: 'User-Agent contains', placeholder: 'e.g. curl or MicroMessenger' },
  { value: 'browser', label: 'Browser', placeholder: 'chrome / safari / firefox / edge' },
  { value: 'language', label: 'Accept-Language', placeholder: 'e.g. zh-CN or en' },
  { value: 'query-param', label: 'Query param equals', needsKey: true, placeholder: 'Expected value' },
  { value: 'any-value-query-param', label: 'Query param present', needsKey: true, placeholder: '(optional)' },
  { value: 'valueless-query-param', label: 'Valueless query param', needsKey: true, placeholder: '(leave blank)' },
  { value: 'before-date', label: 'Before date (ISO)', placeholder: 'e.g. 2027-01-01T00:00:00Z' },
  { value: 'after-date', label: 'After date (ISO)', placeholder: 'e.g. 2026-12-01T00:00:00Z' },
];

const LOCK_ICON_SVG =
  '<svg aria-hidden="true" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="flex-shrink:0"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>';

const INJECTED_MENU_ATTR = 'data-shlink-pwd-menu-item';
const INJECTED_PORTAL_ATTR = 'data-shlink-pwd-portal';

const DEFAULT_PENDING_CONFIG: PendingCreatePasswordConfig = {
  enabled: false,
  password: '',
  hint: '',
  mode: 'always',
  conditionSource: 'custom',
  matchLogic: 'all',
  conditions: [{ type: 'geolocation-country-code', matchValue: '' }],
};

async function fetchShortCodePassword(
  serverId: string,
  shortCode: string,
): Promise<{ rule: LinkPasswordRuleView | null; redirectRules: RedirectRuleSummary[] }> {
  const res = await fetch(
    `/server/${encodeURIComponent(serverId)}/link-passwords?shortCode=${encodeURIComponent(shortCode)}`,
    { credentials: 'same-origin' },
  );
  if (!res.ok) {
    throw new Error('Failed to load password settings.');
  }
  return (await res.json()) as { rule: LinkPasswordRuleView | null; redirectRules: RedirectRuleSummary[] };
}

export async function saveShortCodePassword(
  serverId: string,
  payload: {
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
  },
): Promise<LinkPasswordRuleView> {
  const res = await fetch(`/server/${encodeURIComponent(serverId)}/link-passwords`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ intent: 'save', ...payload }),
  });
  const data = (await res.json()) as { ok?: boolean; rule?: LinkPasswordRuleView; error?: string };
  if (!res.ok || !data.ok || !data.rule) {
    throw new Error(data.error || 'Failed to save password settings.');
  }
  return data.rule;
}

async function deleteShortCodePassword(serverId: string, shortCode: string): Promise<void> {
  const res = await fetch(`/server/${encodeURIComponent(serverId)}/link-passwords`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ intent: 'delete', shortCode }),
  });
  if (!res.ok) {
    throw new Error('Failed to remove password protection.');
  }
}

const ConditionsEditor: FC<{
  conditions: GateCondition[];
  onChange: (next: GateCondition[]) => void;
  disabled?: boolean;
}> = ({ conditions, onChange, disabled }) => {
  const update = (idx: number, patch: Partial<GateCondition>) => {
    onChange(conditions.map((c, i) => (i === idx ? { ...c, ...patch } : c)));
  };
  const add = () => onChange([...conditions, { type: 'ip-address', matchValue: '' }]);
  const remove = (idx: number) => {
    if (conditions.length <= 1) return;
    onChange(conditions.filter((_, i) => i !== idx));
  };

  return (
    <div className="flex flex-col gap-y-2">
      {conditions.map((cond, idx) => {
        const meta = CONDITION_TYPE_OPTIONS.find((o) => o.value === cond.type);
        return (
          <div key={idx} className="flex flex-wrap items-center gap-2">
            <select
              value={cond.type}
              disabled={disabled}
              onChange={(e) =>
                update(idx, { type: e.target.value as GateConditionType, matchKey: undefined })
              }
              className="h-9 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-primary dark:bg-dm-primary text-lm-input-text dark:text-dm-input-text [&>option]:bg-lm-primary [&>option]:text-lm-input-text dark:[&>option]:bg-dm-primary dark:[&>option]:text-dm-input-text px-2.5 text-sm"
            >
              {CONDITION_TYPE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            {meta?.needsKey && (
              <input
                type="text"
                value={cond.matchKey ?? ''}
                disabled={disabled}
                onChange={(e) => update(idx, { matchKey: e.target.value })}
                placeholder="Param name"
                className="h-9 w-32 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-primary dark:bg-dm-primary text-lm-input-text dark:text-dm-input-text [&>option]:bg-lm-primary [&>option]:text-lm-input-text dark:[&>option]:bg-dm-primary dark:[&>option]:text-dm-input-text px-2.5 text-sm"
              />
            )}
            <input
              type="text"
              value={cond.matchValue}
              disabled={disabled}
              onChange={(e) => update(idx, { matchValue: e.target.value })}
              placeholder={meta?.placeholder ?? 'Value'}
              className="h-9 flex-1 min-w-36 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-primary dark:bg-dm-primary text-lm-input-text dark:text-dm-input-text [&>option]:bg-lm-primary [&>option]:text-lm-input-text dark:[&>option]:bg-dm-primary dark:[&>option]:text-dm-input-text px-2.5 text-sm"
            />
            {conditions.length > 1 && (
              <Button type="button" variant="secondary" disabled={disabled} onClick={() => remove(idx)}>
                Remove
              </Button>
            )}
          </div>
        );
      })}
      <div>
        <Button type="button" variant="secondary" disabled={disabled} onClick={add}>
          + Add condition
        </Button>
      </div>
    </div>
  );
};

/**
 * Reusable editor for a specific shortCode (used in the ... dropdown modal,
 * the Manage redirect rules page, and inside the Redirect rule modal).
 */
const ShortCodePasswordEditor: FC<{
  serverId: string;
  shortCode: string;
  defaultPreferShlinkRule?: boolean;
  compact?: boolean;
  onSaved?: (rule: LinkPasswordRuleView | null) => void;
  onClose?: () => void;
}> = ({ serverId, shortCode, defaultPreferShlinkRule = false, compact = false, onSaved, onClose }) => {
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const [existingId, setExistingId] = useState<string | undefined>(undefined);
  const [enabled, setEnabled] = useState(true);
  const [password, setPassword] = useState('');
  const [hint, setHint] = useState('');
  const [mode, setMode] = useState<GateMode>(defaultPreferShlinkRule ? 'require_on_match' : 'always');
  const [conditionSource, setConditionSource] = useState<ConditionSource>(
    defaultPreferShlinkRule ? 'shlink_rule' : 'custom',
  );
  const [matchLogic, setMatchLogic] = useState<MatchLogic>('all');
  const [conditions, setConditions] = useState<GateCondition[]>([
    { type: 'geolocation-country-code', matchValue: '' },
  ]);
  const [shlinkRulePriority, setShlinkRulePriority] = useState<string>('0');
  const [redirectRules, setRedirectRules] = useState<RedirectRuleSummary[]>([]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    setSuccess(null);
    fetchShortCodePassword(serverId, shortCode)
      .then(({ rule, redirectRules: rr }) => {
        if (!active) return;
        setRedirectRules(rr);
        if (rule) {
          setExistingId(rule.id);
          setEnabled(rule.enabled);
          setPassword('');
          setHint(rule.hint);
          setMode(rule.mode);
          setConditionSource(
            rule.conditionSource === 'none'
              ? defaultPreferShlinkRule
                ? 'shlink_rule'
                : 'custom'
              : rule.conditionSource,
          );
          setMatchLogic(rule.matchLogic);
          setConditions(
            rule.conditions.length > 0 ? rule.conditions : [{ type: 'geolocation-country-code', matchValue: '' }],
          );
          setShlinkRulePriority(String(rule.shlinkRulePriority ?? 0));
        } else {
          setExistingId(undefined);
          setEnabled(true);
          setPassword('');
          setHint('');
          setMode(defaultPreferShlinkRule ? 'require_on_match' : 'always');
          setConditionSource(defaultPreferShlinkRule ? 'shlink_rule' : 'custom');
          setMatchLogic('all');
          setConditions([{ type: 'geolocation-country-code', matchValue: '' }]);
          setShlinkRulePriority('0');
        }
      })
      .catch((e) => {
        if (active) setError(e instanceof Error ? e.message : 'Failed to load password settings.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [serverId, shortCode, defaultPreferShlinkRule]);

  const handleSave = async () => {
    setSaving(true);
    setError(null);
    setSuccess(null);
    try {
      const saved = await saveShortCodePassword(serverId, {
        id: existingId,
        shortCode,
        password,
        enabled,
        mode,
        conditionSource: mode === 'always' ? 'none' : conditionSource,
        matchLogic,
        conditions,
        shlinkRulePriority: mode !== 'always' && conditionSource === 'shlink_rule' ? Number(shlinkRulePriority) : null,
        hint,
      });
      setExistingId(saved.id);
      setPassword('');
      setSuccess('Password protection saved.');
      onSaved?.(saved);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to save password settings.');
    } finally {
      setSaving(false);
    }
  };

  const handleRemove = async () => {
    setSaving(true);
    setError(null);
    setSuccess(null);
    try {
      await deleteShortCodePassword(serverId, shortCode);
      setExistingId(undefined);
      setPassword('');
      setHint('');
      setSuccess('Password protection removed.');
      onSaved?.(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to remove password protection.');
    } finally {
      setSaving(false);
    }
  };

  if (loading) {
    return <p className="text-sm opacity-75">Loading password settings...</p>;
  }

  return (
    <div className="flex flex-col gap-y-3">
      {error && (
        <div className="p-2.5 rounded-md bg-red-50 dark:bg-red-950/40 border border-red-300 dark:border-red-800 text-sm text-red-800 dark:text-red-300">
          {error}
        </div>
      )}
      {success && (
        <div className="p-2.5 rounded-md bg-green-50 dark:bg-green-950/40 border border-green-300 dark:border-green-800 text-sm text-green-800 dark:text-green-300">
          {success}
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <LabelledRevealablePasswordInput
          label={existingId ? 'New password (blank to keep current)' : 'Password'}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          disabled={saving}
          autoComplete="new-password"
          data-1p-ignore="true"
          data-lpignore="true"
        />
        <LabelledInput
          label="Optional hint (shown on password page)"
          value={hint}
          onChange={(e) => setHint(e.target.value)}
          placeholder="e.g. 内部资料访问密码"
          disabled={saving}
        />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <label className="flex flex-col gap-1 text-sm">
          <span className="font-medium">Protection mode</span>
          <select
            value={mode}
            onChange={(e) => setMode(e.target.value as GateMode)}
            disabled={saving}
            className="h-10 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-primary dark:bg-dm-primary text-lm-input-text dark:text-dm-input-text [&>option]:bg-lm-primary [&>option]:text-lm-input-text dark:[&>option]:bg-dm-primary dark:[&>option]:text-dm-input-text px-3 text-sm"
          >
            <option value="always">Always require password</option>
            <option value="require_on_match">Require password when condition / redirect rule matches</option>
            <option value="bypass_on_match">Bypass password when condition / redirect rule matches</option>
          </select>
        </label>

        {mode !== 'always' && (
          <label className="flex flex-col gap-1 text-sm">
            <span className="font-medium">Condition source</span>
            <select
              value={conditionSource}
              onChange={(e) => setConditionSource(e.target.value as ConditionSource)}
              disabled={saving}
              className="h-10 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-primary dark:bg-dm-primary text-lm-input-text dark:text-dm-input-text [&>option]:bg-lm-primary [&>option]:text-lm-input-text dark:[&>option]:bg-dm-primary dark:[&>option]:text-dm-input-text px-3 text-sm"
            >
              <option value="shlink_rule">Linked Shlink redirect rule on /{shortCode}</option>
              <option value="custom">Custom conditions (GeoIP, IP/CIDR, Device, Query...)</option>
            </select>
          </label>
        )}
      </div>

      {mode !== 'always' && conditionSource === 'shlink_rule' && (
        <label className="flex flex-col gap-1 text-sm">
          <span className="font-medium">Which redirect rule?</span>
          <select
            value={shlinkRulePriority}
            onChange={(e) => setShlinkRulePriority(e.target.value)}
            disabled={saving}
            className="h-10 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-primary dark:bg-dm-primary text-lm-input-text dark:text-dm-input-text [&>option]:bg-lm-primary [&>option]:text-lm-input-text dark:[&>option]:bg-dm-primary dark:[&>option]:text-dm-input-text px-3 text-sm"
          >
            <option value="0">Any redirect rule on /{shortCode}</option>
            {redirectRules.map((r) => (
              <option key={r.priority} value={String(r.priority)}>
                Rule #{r.priority}: {r.summary}
              </option>
            ))}
            {[1, 2, 3, 4, 5]
              .filter((p) => !redirectRules.some((r) => r.priority === p))
              .map((p) => (
                <option key={p} value={String(p)}>
                  Rule #{p}
                </option>
              ))}
          </select>
        </label>
      )}

      {mode !== 'always' && conditionSource === 'custom' && (
        <div className="flex flex-col gap-y-2 p-3 rounded-md border border-lm-border dark:border-dm-border bg-black/[0.02] dark:bg-white/[0.02]">
          <label className="flex items-center gap-2 text-sm">
            <span className="font-medium">Match logic:</span>
            <select
              value={matchLogic}
              onChange={(e) => setMatchLogic(e.target.value as MatchLogic)}
              disabled={saving}
              className="h-8 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-primary dark:bg-dm-primary text-lm-input-text dark:text-dm-input-text [&>option]:bg-lm-primary [&>option]:text-lm-input-text dark:[&>option]:bg-dm-primary dark:[&>option]:text-dm-input-text px-2 text-sm"
            >
              <option value="all">ALL conditions (AND)</option>
              <option value="any">ANY condition (OR)</option>
            </select>
          </label>
          <ConditionsEditor conditions={conditions} onChange={setConditions} disabled={saving} />
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
        <label className="flex items-center gap-2 cursor-pointer text-sm">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
            disabled={saving}
            className="size-4"
          />
          <span>Password protection enabled</span>
        </label>

        <div className="flex items-center gap-2">
          {existingId && (
            <Button type="button" variant="danger" disabled={saving} onClick={handleRemove}>
              Remove password
            </Button>
          )}
          {onClose && !compact && (
            <Button type="button" variant="secondary" disabled={saving} onClick={onClose}>
              Close
            </Button>
          )}
          <Button type="button" solid disabled={saving} onClick={handleSave}>
            {saving ? 'Saving...' : existingId ? 'Update password' : 'Save password'}
          </Button>
        </div>
      </div>
    </div>
  );
};

/**
 * Place A: Password protection card rendered on /server/:serverId/create-short-url
 */
const CreateShortUrlPasswordCard: FC<{
  config: PendingCreatePasswordConfig;
  onChange: (next: PendingCreatePasswordConfig) => void;
  statusBanner: { type: 'success' | 'error'; message: string } | null;
}> = ({ config, onChange, statusBanner }) => {
  return (
    <div className="w-full">
      <SimpleCard title="Password protection (optional)" bodyClassName="flex flex-col gap-y-3">
        {statusBanner && (
          <div
            className={
              'p-2.5 rounded-md border text-sm ' +
              (statusBanner.type === 'success'
                ? 'bg-green-50 dark:bg-green-950/40 border-green-300 dark:border-green-800 text-green-800 dark:text-green-300'
                : 'bg-red-50 dark:bg-red-950/40 border-red-300 dark:border-red-800 text-red-800 dark:text-red-300')
            }
          >
            {statusBanner.message}
          </div>
        )}

        <label className="flex items-center gap-2 cursor-pointer text-sm">
          <input
            type="checkbox"
            checked={config.enabled}
            onChange={(e) => onChange({ ...config, enabled: e.target.checked })}
            className="size-4"
          />
          <span>Require a password when visiting this newly created short URL</span>
        </label>

        {config.enabled && (
          <>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <LabelledRevealablePasswordInput
                label="Password"
                value={config.password}
                onChange={(e) => onChange({ ...config, password: e.target.value })}
                placeholder="Enter password to protect this link"
                autoComplete="new-password"
                data-1p-ignore="true"
                data-lpignore="true"
              />
              <LabelledInput
                label="Optional hint (shown on password page)"
                value={config.hint}
                onChange={(e) => onChange({ ...config, hint: e.target.value })}
                placeholder="e.g. 内部资料访问密码"
              />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <label className="flex flex-col gap-1 text-sm">
                <span className="font-medium">Protection mode</span>
                <select
                  value={config.mode}
                  onChange={(e) => onChange({ ...config, mode: e.target.value as GateMode })}
                  className="h-10 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-primary dark:bg-dm-primary text-lm-input-text dark:text-dm-input-text [&>option]:bg-lm-primary [&>option]:text-lm-input-text dark:[&>option]:bg-dm-primary dark:[&>option]:text-dm-input-text px-3 text-sm"
                >
                  <option value="always">Always require password</option>
                  <option value="require_on_match">Conditional: require password on match</option>
                  <option value="bypass_on_match">Conditional: bypass password on match</option>
                </select>
              </label>

              {config.mode !== 'always' && (
                <label className="flex flex-col gap-1 text-sm">
                  <span className="font-medium">Match logic</span>
                  <select
                    value={config.matchLogic}
                    onChange={(e) => onChange({ ...config, matchLogic: e.target.value as MatchLogic })}
                    className="h-10 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-primary dark:bg-dm-primary text-lm-input-text dark:text-dm-input-text [&>option]:bg-lm-primary [&>option]:text-lm-input-text dark:[&>option]:bg-dm-primary dark:[&>option]:text-dm-input-text px-3 text-sm"
                  >
                    <option value="all">ALL conditions (AND)</option>
                    <option value="any">ANY condition (OR)</option>
                  </select>
                </label>
              )}
            </div>

            {config.mode !== 'always' && (
              <ConditionsEditor
                conditions={config.conditions}
                onChange={(conditions) => onChange({ ...config, conditions })}
              />
            )}

            <p className="text-xs opacity-75">
              This password rule will be saved automatically as soon as you click Save above to create the short URL.
            </p>
          </>
        )}
      </SimpleCard>
    </div>
  );
};


const RedirectRulePasswordSection: FC<{
  slot: RulePasswordSlotElement;
}> = ({ slot }) => {
  const [draft, setDraft] = useState<RulePasswordDraft | null>(() => slot.__hiyygPwd ?? null);

  useEffect(() => {
    const syncFromSlot = () => {
      setDraft(slot.__hiyygPwd ?? null);
    };
    syncFromSlot();
    slot.addEventListener('hiyyg-rule-pwd-slot-update', syncFromSlot);
    return () => slot.removeEventListener('hiyyg-rule-pwd-slot-update', syncFromSlot);
  }, [slot]);

  const commit = (next: RulePasswordDraft | null) => {
    setDraft(next);
    slot.__hiyygSetPwd?.(next);
  };

  const selectedMode: 'inherit' | 'require_password' | 'bypass_link_password' = draft?.action ?? 'inherit';
  const needsPassword =
    selectedMode === 'require_password' && !draft?.hasExistingPassword && !(draft?.password ?? '').trim();

  return (
    <div className="flex flex-col gap-y-3">
      <div className="flex flex-col gap-0.5">
        <div className="text-sm font-semibold">Rule password (optional)</div>
        <p className="text-xs opacity-75 m-0">
          Set a password specifically for visitors matching this redirect rule, or bypass the whole-link password.
        </p>
      </div>

      <label className="flex flex-col gap-1 text-sm">
        <span className="font-medium">Password behavior for this rule</span>
        <select
          value={selectedMode}
          onChange={(e) => {
            const val = e.target.value as 'inherit' | 'require_password' | 'bypass_link_password';
            if (val === 'inherit') {
              commit(null);
            } else if (val === 'bypass_link_password') {
              commit({
                action: 'bypass_link_password',
                sourcePriority: draft?.sourcePriority ?? null,
              });
            } else {
              commit({
                action: 'require_password',
                hasExistingPassword: draft?.hasExistingPassword ?? false,
                sourcePriority: draft?.sourcePriority ?? null,
                password: draft?.password ?? '',
                hint: draft?.hint ?? '',
              });
            }
          }}
          className="h-10 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-primary dark:bg-dm-primary text-lm-input-text dark:text-dm-input-text [&>option]:bg-lm-primary [&>option]:text-lm-input-text dark:[&>option]:bg-dm-primary dark:[&>option]:text-dm-input-text px-3 text-sm"
        >
          <option value="inherit">None (follow link default)</option>
          <option value="require_password">Require password for this rule</option>
          <option value="bypass_link_password">Bypass link password for this rule</option>
        </select>
      </label>

      {selectedMode === 'require_password' && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <LabelledRevealablePasswordInput
            label={draft?.hasExistingPassword ? 'New password (leave blank to keep current)' : 'Password'}
            value={draft?.password ?? ''}
            onChange={(e) =>
              commit({
                action: 'require_password',
                hasExistingPassword: draft?.hasExistingPassword ?? false,
                sourcePriority: draft?.sourcePriority ?? null,
                password: e.target.value,
                hint: draft?.hint ?? '',
              })
            }
            placeholder={draft?.hasExistingPassword ? 'Leave blank to keep existing password' : 'Enter password for this rule'}
            autoComplete="new-password"
            data-1p-ignore="true"
            data-lpignore="true"
          />
          <LabelledInput
            label="Optional hint (shown on password page)"
            value={draft?.hint ?? ''}
            onChange={(e) =>
              commit({
                action: 'require_password',
                hasExistingPassword: draft?.hasExistingPassword ?? false,
                sourcePriority: draft?.sourcePriority ?? null,
                password: draft?.password ?? '',
                hint: e.target.value,
              })
            }
            placeholder="e.g. 内部资料访问密码"
          />
        </div>
      )}

      {needsPassword && (
        <p className="text-xs text-amber-700 dark:text-amber-400 m-0">
          Enter a password for this rule before clicking Confirm.
        </p>
      )}

      {selectedMode === 'bypass_link_password' && (
        <p className="text-xs opacity-75 m-0">
          Visitors matching this rule will skip any whole-link password protection and redirect directly.
        </p>
      )}
    </div>
  );
};

/**
 * Orchestrates all 3 native UI integrations inside ShlinkWebComponentContainer:
 * - Place A: Create short URL page
 * - Place B: Short URL row "..." dropdown menu -> Password protection modal
 * - Place C: Manage redirect rules page + inside Redirect rule modal
 */
export const LinkPasswordIntegrations: FC<{
  serverId: string;
  containerRef: RefObject<HTMLDivElement | null>;
  pendingCreateConfigRef: RefObject<PendingCreatePasswordConfig>;
  createStatusBanner: { type: 'success' | 'error'; message: string } | null;
  onPendingConfigChange: (next: PendingCreatePasswordConfig) => void;
  pendingCreateConfig: PendingCreatePasswordConfig;
}> = ({
  serverId,
  containerRef,
  createStatusBanner,
  onPendingConfigChange,
  pendingCreateConfig,
}) => {
  const { pathname } = useLocation();
  const [modalShortCode, setModalShortCode] = useState<string | null>(null);
  const [protectedCodes, setProtectedCodes] = useState<Set<string>>(() => new Set());
  const [createPortalHost, setCreatePortalHost] = useState<HTMLElement | null>(null);
  const [redirectRulePwdSlot, setRedirectRulePwdSlot] = useState<RulePasswordSlotElement | null>(null);

  const isCreatePage = pathname.endsWith('/create-short-url');
  const isOverviewPage = pathname.endsWith('/overview');
  const redirectRulesMatch = pathname.match(/\/short-code\/([^/]+)\/redirect-rules\/?$/);
  const redirectRulesShortCode = redirectRulesMatch ? decodeURIComponent(redirectRulesMatch[1]) : null;

  const refreshProtectedCodes = useCallback(() => {
    fetch(`/server/${encodeURIComponent(serverId)}/link-passwords`, { credentials: 'same-origin' })
      .then((r) => (r.ok ? r.json() : null))
      .then((data: { rules?: Array<{ shortCode: string; enabled: boolean }> } | null) => {
        if (!data?.rules) return;
        setProtectedCodes(new Set(data.rules.filter((r) => r.enabled).map((r) => r.shortCode)));
      })
      .catch(() => {});
  }, [serverId]);

  useEffect(() => {
    refreshProtectedCodes();
  }, [refreshProtectedCodes, pathname]);

  // Place A (create-short-url & overview inline advanced form): keep password card inside the form right above Save.
  useEffect(() => {
    const root = containerRef.current;
    if (!root) return;

    const findAdvancedCreateForm = (): HTMLFormElement | null => {
      const forms = Array.from(root.querySelectorAll<HTMLFormElement>('form[name="shortUrlForm"]'));
      return (
        forms.find((form) => {
          const text = form.textContent ?? '';
          return text.includes('Extra checks') || text.includes('Main options') || text.includes('Configure behavior');
        }) ?? null
      );
    };

    const placeCreateHost = (): HTMLElement | null => {
      const wantsCreateCard = isCreatePage || isOverviewPage;
      const form = wantsCreateCard ? findAdvancedCreateForm() : null;
      const existing = root.querySelector(`[${INJECTED_PORTAL_ATTR}="create"]`) as HTMLElement | null;
      if (!form) {
        existing?.remove();
        return null;
      }
      const submit = form.querySelector<HTMLButtonElement>('button[type="submit"]');
      const saveWrap = submit?.parentElement ?? null;
      const host = existing ?? document.createElement('div');
      host.setAttribute(INJECTED_PORTAL_ATTR, 'create');
      host.className = 'w-full';
      if (saveWrap && saveWrap.parentElement === form) {
        if (host.nextElementSibling !== saveWrap || host.parentElement !== form) {
          form.insertBefore(host, saveWrap);
        }
      } else if (host.parentElement !== form) {
        form.appendChild(host);
      }
      return host;
    };

    const syncHosts = () => {
      const createHost = placeCreateHost();
      setCreatePortalHost((prev) => (prev === createHost ? prev : createHost));
    };

    syncHosts();
    const observer = new MutationObserver(syncHosts);
    observer.observe(root, { childList: true, subtree: true });
    return () => observer.disconnect();
  }, [containerRef, isCreatePage, isOverviewPage]);

  // Place B (dropdown menu item) & Place C (Redirect rule modal body portal)
  useEffect(() => {
    const scanDom = () => {
      // Place B: Find any open short URL row dropdown menu containing "Manage redirect rules"
      const links = document.querySelectorAll<HTMLAnchorElement>('a[href*="/short-code/"][href$="/redirect-rules"]');
      for (const link of links) {
        const parent = link.parentElement;
        if (!parent || parent.querySelector(`[${INJECTED_MENU_ATTR}]`)) continue;
        // Ensure this is inside a dropdown menu (has Delete short URL or QR code sibling)
        const hasQrOrDelete =
          parent.textContent?.includes('QR code') || parent.textContent?.includes('Delete short URL');
        if (!hasQrOrDelete) continue;

        const match = link.getAttribute('href')?.match(/\/short-code\/([^/]+)\/redirect-rules$/);
        if (!match) continue;
        const shortCode = decodeURIComponent(match[1]);

        const btn = document.createElement('button');
        btn.type = 'button';
        btn.setAttribute(INJECTED_MENU_ATTR, shortCode);
        btn.className = link.className;
        const isProtected = protectedCodes.has(shortCode);
        btn.innerHTML =
          LOCK_ICON_SVG +
          ' Password protection' +
          (isProtected
            ? ' <span style="margin-left:auto;font-size:11px;padding:1px 6px;border-radius:999px;background:rgba(75,107,251,0.14);color:inherit;">ON</span>'
            : '');
        btn.addEventListener('click', (ev) => {
          ev.preventDefault();
          ev.stopPropagation();
          // Close dropdown
          document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
          setModalShortCode(shortCode);
        });
        link.insertAdjacentElement('afterend', btn);
      }

      // Place C (modal): Detect open "Redirect rule" modal slot for per-rule password settings
      if (redirectRulesShortCode) {
        const slot = document.querySelector<RulePasswordSlotElement>('[data-hiyyg-rule-pwd-slot="true"]');
        setRedirectRulePwdSlot((prev) => (prev === slot ? prev : slot));
      } else {
        setRedirectRulePwdSlot(null);
      }
    };

    scanDom();
    const observer = new MutationObserver(scanDom);
    observer.observe(document.body, { childList: true, subtree: true });
    return () => observer.disconnect();
  }, [protectedCodes, redirectRulesShortCode]);

  return (
    <>
      {/* Place A: Create short URL page */}
      {(isCreatePage || isOverviewPage) &&
        createPortalHost &&
        createPortal(
          <CreateShortUrlPasswordCard
            config={pendingCreateConfig}
            onChange={onPendingConfigChange}
            statusBanner={createStatusBanner}
          />,
          createPortalHost,
        )}

      {/* Place C (modal): Inside Redirect rule modal — per-rule password config */}
      {redirectRulesShortCode &&
        redirectRulePwdSlot &&
        createPortal(<RedirectRulePasswordSection slot={redirectRulePwdSlot} />, redirectRulePwdSlot)}

      {/* Place B: Modal opened from Short URL "..." dropdown menu */}
      {modalShortCode && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={`Password protection for /${modalShortCode}`}
          className="fixed inset-0 z-1050 flex items-center justify-center bg-black/50 p-4"
          onClick={(e) => {
            if (e.target === e.currentTarget) setModalShortCode(null);
          }}
        >
          <div className="w-full max-w-2xl max-h-[90vh] overflow-y-auto rounded-lg bg-lm-primary dark:bg-dm-primary text-lm-text dark:text-dm-text border border-lm-border dark:border-dm-border shadow-xl p-5">
            <div className="flex items-center justify-between pb-3 mb-4 border-b border-lm-border dark:border-dm-border">
              <h3 className="text-lg font-semibold m-0">
                Password protection:{' '}
                <code className="rounded px-1.5 py-0.5 text-base font-mono bg-lm-secondary dark:bg-dm-secondary text-lm-text dark:text-dm-text">
                  /{modalShortCode}
                </code>
              </h3>
              <button
                type="button"
                aria-label="Close"
                onClick={() => setModalShortCode(null)}
                className="px-2 py-1 text-lg opacity-70 hover:opacity-100 cursor-pointer bg-transparent border-0"
              >
                ×
              </button>
            </div>
            <ShortCodePasswordEditor
              serverId={serverId}
              shortCode={modalShortCode}
              onSaved={() => refreshProtectedCodes()}
              onClose={() => setModalShortCode(null)}
            />
          </div>
        </div>
      )}
    </>
  );
};

export { DEFAULT_PENDING_CONFIG };
