import {
  Button,
  LabelledInput,
  LabelledRevealablePasswordInput,
  SimpleCard,
} from '@shlinkio/shlink-frontend-kit';
import { useState } from 'react';
import type { ActionFunctionArgs, LoaderFunctionArgs } from 'react-router';
import { useFetcher } from 'react-router';
import type {
  ConditionSource,
  GateCondition,
  GateConditionType,
  GateMode,
  MatchLogic,
} from '../../../gate/conditions';
import type { ApiClientBuilder } from '../../api/apiClientBuilder.server';
import { serverContainer } from '../../container/container.server';
import type { LinkPasswordRuleView } from '../../link-passwords/LinkPasswordsService.server';
import {
  LinkPasswordsService,
  LinkPasswordValidationError,
} from '../../link-passwords/LinkPasswordsService.server';
import { ServersRepository } from '../../servers/ServersRepository.server';
import type { RouteComponentProps } from '../types';
import type { Route } from './+types/link-passwords';

type ShortUrlOption = {
  shortCode: string;
  longUrl: string;
  hasRedirectRules: boolean;
  redirectRules: Array<{
    priority: number;
    longUrl: string;
    summary: string;
  }>;
};

const CONDITION_TYPE_OPTIONS: Array<{ value: GateConditionType; label: string; needsKey?: boolean; placeholder: string }> = [
  { value: 'geolocation-country-code', label: 'Country code (GeoIP)', placeholder: 'e.g. CN or CN,US' },
  { value: 'geolocation-city-name', label: 'City name (GeoIP)', placeholder: 'e.g. Beijing' },
  { value: 'ip-address', label: 'IP / CIDR / Wildcard', placeholder: 'e.g. 1.2.3.4, 10.0.0.0/8, 1.2.3.*' },
  { value: 'device', label: 'Device', placeholder: 'desktop / mobile / ios / android / macos / windows / linux' },
  { value: 'user-agent', label: 'User-Agent contains', placeholder: 'e.g. curl or MicroMessenger' },
  { value: 'browser', label: 'Browser', placeholder: 'chrome / safari / firefox / edge' },
  { value: 'language', label: 'Accept-Language', placeholder: 'e.g. zh-CN or en' },
  { value: 'query-param', label: 'Query param equals', needsKey: true, placeholder: 'Expected value' },
  { value: 'any-value-query-param', label: 'Query param present', needsKey: true, placeholder: '(optional)' },
  { value: 'valueless-query-param', label: 'Valueless query param', needsKey: true, placeholder: '(leave blank)' },
  { value: 'before-date', label: 'Before date (ISO)', placeholder: 'e.g. 2027-01-01T00:00:00Z' },
  { value: 'after-date', label: 'After date (ISO)', placeholder: 'e.g. 2026-12-01T00:00:00Z' },
];

async function fetchShortUrlOptions(
  serversRepo: ServersRepository,
  apiClientBuilder: ApiClientBuilder,
): Promise<ShortUrlOption[]> {
  try {
    const servers = await serversRepo.findAll();
    const primary = servers[0];
    if (!primary) return [];
    const client = apiClientBuilder(primary);
    const list = await client.listShortUrls({ itemsPerPage: 100 });
    const items = list.data ?? [];

    const enriched = await Promise.all(
      items.map(async (item: { shortCode: string; longUrl: string; hasRedirectRules?: boolean }): Promise<ShortUrlOption> => {
        const redirectRules: ShortUrlOption['redirectRules'] = [];
        if (item.hasRedirectRules) {
          try {
            const rulesResp = await client.getShortUrlRedirectRules({ shortCode: item.shortCode });
            for (const r of rulesResp.redirectRules ?? []) {
              const summary = r.conditions
                .map((c: { type: string; matchKey?: string | null; matchValue?: string | null }) => `${c.type}:${c.matchKey ? `${c.matchKey}=` : ''}${c.matchValue ?? ''}`)
                .join(' & ');
              redirectRules.push({
                priority: r.priority,
                longUrl: r.longUrl,
                summary: summary || r.longUrl,
              });
            }
          } catch {
            // ignore individual rule fetch failure
          }
        }
        return {
          shortCode: item.shortCode,
          longUrl: item.longUrl,
          hasRedirectRules: Boolean(item.hasRedirectRules),
          redirectRules,
        };
      }),
    );

    return enriched;
  } catch {
    return [];
  }
}

export async function loader(
  _args: LoaderFunctionArgs,
  linkPasswordsService: LinkPasswordsService = serverContainer[LinkPasswordsService.name],
  serversRepo: ServersRepository = serverContainer[ServersRepository.name],
  apiClientBuilder: ApiClientBuilder = serverContainer.apiClientBuilder,
) {
  const [rules, lockouts, shortUrls, ipWhitelist, bypassTokens] = await Promise.all([
    linkPasswordsService.listRules(),
    linkPasswordsService.listActiveLockouts(),
    fetchShortUrlOptions(serversRepo, apiClientBuilder),
    linkPasswordsService.listIpWhitelist(),
    linkPasswordsService.listBypassTokens(),
  ]);

  return { rules, lockouts, shortUrls, ipWhitelist, bypassTokens };
}

export async function action(
  { request }: ActionFunctionArgs,
  linkPasswordsService: LinkPasswordsService = serverContainer[LinkPasswordsService.name],
) {
  const formData = await request.formData();
  const intent = String(formData.get('intent') ?? '');

  try {
    if (intent === 'save') {
      const id = String(formData.get('id') ?? '').trim() || undefined;
      const shortCode = String(formData.get('shortCode') ?? '');
      const password = String(formData.get('password') ?? '');
      const enabled = formData.get('enabled') === 'true' || formData.get('enabled') === 'on';
      const mode = String(formData.get('mode') ?? 'always') as GateMode;
      const conditionSource = String(formData.get('conditionSource') ?? 'none') as ConditionSource;
      const matchLogic = String(formData.get('matchLogic') ?? 'all') as MatchLogic;
      const hint = String(formData.get('hint') ?? '');
      const priorityRaw = String(formData.get('shlinkRulePriority') ?? '').trim();
      const shlinkRulePriority = priorityRaw === '' ? null : Number(priorityRaw);

      let conditions: GateCondition[] = [];
      const conditionsRaw = String(formData.get('conditionsJson') ?? '[]');
      try {
        const parsed = JSON.parse(conditionsRaw);
        if (Array.isArray(parsed)) {
          conditions = parsed;
        }
      } catch {
        throw new LinkPasswordValidationError('Invalid conditions JSON.');
      }

      await linkPasswordsService.saveRule({
        id,
        shortCode,
        password,
        enabled,
        mode,
        conditionSource,
        matchLogic,
        conditions,
        shlinkRulePriority,
        hint,
      });
      return { status: 'success' as const, message: `Password rule saved for "${shortCode.trim()}".` };
    }

    if (intent === 'toggle') {
      const id = String(formData.get('id') ?? '');
      const enabled = formData.get('enabled') === 'true';
      await linkPasswordsService.toggleRule(id, enabled);
      return { status: 'success' as const, message: enabled ? 'Rule enabled.' : 'Rule disabled.' };
    }

    if (intent === 'delete') {
      const id = String(formData.get('id') ?? '');
      await linkPasswordsService.deleteRule(id);
      return { status: 'success' as const, message: 'Rule deleted.' };
    }

    if (intent === 'unlock_ip') {
      const clientIp = String(formData.get('clientIp') ?? '');
      await linkPasswordsService.unlockIp(clientIp);
      return { status: 'success' as const, message: `Unlocked IP ${clientIp}.` };
    }

    if (intent === 'add_ip_whitelist') {
      await linkPasswordsService.addIpWhitelist(
        String(formData.get('cidr') ?? ''),
        String(formData.get('note') ?? ''),
      );
      return { status: 'success' as const, message: 'Whitelist IP/CIDR added.' };
    }

    if (intent === 'delete_ip_whitelist') {
      await linkPasswordsService.deleteIpWhitelist(String(formData.get('id') ?? ''));
      return { status: 'success' as const, message: 'Whitelist IP/CIDR removed.' };
    }

    if (intent === 'create_bypass_token') {
      const token = await linkPasswordsService.createBypassToken(
        String(formData.get('label') ?? ''),
        String(formData.get('token') ?? ''),
      );
      return {
        status: 'success' as const,
        message: 'Bypass token created. Copy it now; it will not be shown again.',
        createdToken: token,
      };
    }

    if (intent === 'delete_bypass_token') {
      await linkPasswordsService.deleteBypassToken(String(formData.get('id') ?? ''));
      return { status: 'success' as const, message: 'Bypass token revoked.' };
    }

    if (intent === 'clear_link_lock') {
      const shortCode = String(formData.get('shortCode') ?? '');
      await linkPasswordsService.clearLinkLevelLock(shortCode);
      return { status: 'success' as const, message: `Cleared distributed protection for /${shortCode.trim()}.` };
    }

    return { status: 'error' as const, message: 'Unknown action.' };
  } catch (e) {
    if (e instanceof LinkPasswordValidationError) {
      return { status: 'error' as const, message: e.message };
    }
    throw e;
  }
}

function formatModeLabel(mode: GateMode): string {
  switch (mode) {
    case 'always':
      return 'Always require password';
    case 'require_on_match':
      return 'Require password on match';
    case 'bypass_on_match':
      return 'Bypass password on match';
  }
}

function formatRuleConditionSummary(rule: LinkPasswordRuleView): string {
  if (rule.mode === 'always') return 'Every visit';
  if (rule.conditionSource === 'shlink_rule') {
    return rule.shlinkRulePriority && rule.shlinkRulePriority > 0
      ? `Linked Shlink redirect rule #${rule.shlinkRulePriority}`
      : 'Any linked Shlink redirect rule';
  }
  if (rule.conditions.length === 0) return 'No conditions';
  const sep = rule.matchLogic === 'any' ? ' OR ' : ' AND ';
  return rule.conditions
    .map((c) => `${c.type}(${c.matchKey ? `${c.matchKey}=` : ''}${c.matchValue})`)
    .join(sep);
}

export default function LinkPasswordsPage({ loaderData }: RouteComponentProps<Route.ComponentProps>) {
  const fetcher = useFetcher<typeof action>();
  const isSubmitting = fetcher.state !== 'idle';

  const [editingId, setEditingId] = useState<string>('');
  const [shortCode, setShortCode] = useState<string>('');
  const [password, setPassword] = useState<string>('');
  const [enabled, setEnabled] = useState<boolean>(true);
  const [mode, setMode] = useState<GateMode>('always');
  const [conditionSource, setConditionSource] = useState<ConditionSource>('custom');
  const [matchLogic, setMatchLogic] = useState<MatchLogic>('all');
  const [conditions, setConditions] = useState<GateCondition[]>([
    { type: 'geolocation-country-code', matchValue: '' },
  ]);
  const [shlinkRulePriority, setShlinkRulePriority] = useState<string>('0');
  const [hint, setHint] = useState<string>('');

  const selectedShortUrl = loaderData.shortUrls.find((u) => u.shortCode === shortCode.trim());

  const resetForm = () => {
    setEditingId('');
    setShortCode('');
    setPassword('');
    setEnabled(true);
    setMode('always');
    setConditionSource('custom');
    setMatchLogic('all');
    setConditions([{ type: 'geolocation-country-code', matchValue: '' }]);
    setShlinkRulePriority('0');
    setHint('');
  };

  const startEdit = (rule: LinkPasswordRuleView) => {
    setEditingId(rule.id);
    setShortCode(rule.shortCode);
    setPassword('');
    setEnabled(rule.enabled);
    setMode(rule.mode);
    setConditionSource(rule.conditionSource === 'none' ? 'custom' : rule.conditionSource);
    setMatchLogic(rule.matchLogic);
    setConditions(
      rule.conditions.length > 0 ? rule.conditions : [{ type: 'geolocation-country-code', matchValue: '' }],
    );
    setShlinkRulePriority(String(rule.shlinkRulePriority ?? 0));
    setHint(rule.hint);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const updateCondition = (index: number, patch: Partial<GateCondition>) => {
    setConditions((prev) => prev.map((c, idx) => (idx === index ? { ...c, ...patch } : c)));
  };

  const addCondition = () => {
    setConditions((prev) => [...prev, { type: 'ip-address', matchValue: '' }]);
  };

  const removeCondition = (index: number) => {
    setConditions((prev) => (prev.length <= 1 ? prev : prev.filter((_, idx) => idx !== index)));
  };

  return (
    <div className="flex flex-col gap-y-6 max-w-5xl">
      {fetcher.data?.status === 'success' && (
        <div className="p-3 rounded-md bg-green-50 dark:bg-green-950/40 border border-green-300 dark:border-green-800 text-sm text-green-800 dark:text-green-300">
          {fetcher.data.message}
        </div>
      )}
      {fetcher.data?.status === 'error' && (
        <div className="p-3 rounded-md bg-red-50 dark:bg-red-950/40 border border-red-300 dark:border-red-800 text-sm text-red-800 dark:text-red-300">
          {fetcher.data.message}
        </div>
      )}

      <SimpleCard
        title={editingId ? `Edit password rule: ${shortCode}` : 'Create / Update Link Password Rule'}
        bodyClassName="flex flex-col gap-y-4"
      >
        <p className="text-sm opacity-80">
          Protect individual short links with a password — either always or conditionally (using custom IP/GeoIP/device/query
          conditions or linked to existing Shlink redirect rules). Clients can authenticate via browser form,{' '}
          <code>?pwd=...</code> query parameter, or <code>X-Link-Password</code> header.
        </p>

        <fetcher.Form method="post" className="flex flex-col gap-y-4">
          <input type="hidden" name="intent" value="save" />
          <input type="hidden" name="id" value={editingId} />
          <input type="hidden" name="conditionsJson" value={JSON.stringify(conditions)} />

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="flex flex-col gap-1">
              <LabelledInput
                label="Short code"
                name="shortCode"
                value={shortCode}
                onChange={(e) => setShortCode(e.target.value)}
                list="shlink-short-codes"
                placeholder="e.g. demo"
                required
                disabled={isSubmitting}
              />
              <datalist id="shlink-short-codes">
                {loaderData.shortUrls.map((u) => (
                  <option key={u.shortCode} value={u.shortCode}>
                    {u.longUrl}
                  </option>
                ))}
              </datalist>
            </div>

            <div className="flex flex-col gap-1">
              <LabelledRevealablePasswordInput
                label={editingId ? 'New password (leave blank to keep current)' : 'Password'}
                name="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required={!editingId}
                disabled={isSubmitting}
                autoComplete="new-password"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <label className="flex flex-col gap-1 text-sm">
              <span className="font-medium">Protection mode</span>
              <select
                name="mode"
                value={mode}
                onChange={(e) => setMode(e.target.value as GateMode)}
                disabled={isSubmitting}
                className="h-10 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-main dark:bg-dm-main px-3 text-sm"
              >
                <option value="always">Always require password</option>
                <option value="require_on_match">Conditional: require password when condition matches</option>
                <option value="bypass_on_match">Conditional: bypass password when condition matches</option>
              </select>
            </label>

            <LabelledInput
              label="Optional hint (shown on password page)"
              name="hint"
              value={hint}
              onChange={(e) => setHint(e.target.value)}
              placeholder="e.g. 内部资料访问密码"
              disabled={isSubmitting}
            />
          </div>

          {mode !== 'always' && (
            <div className="flex flex-col gap-y-3 p-4 rounded-md border border-lm-border dark:border-dm-border bg-black/[0.02] dark:bg-white/[0.02]">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <label className="flex flex-col gap-1 text-sm">
                  <span className="font-medium">Condition source</span>
                  <select
                    name="conditionSource"
                    value={conditionSource}
                    onChange={(e) => setConditionSource(e.target.value as ConditionSource)}
                    disabled={isSubmitting}
                    className="h-10 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-main dark:bg-dm-main px-3 text-sm"
                  >
                    <option value="custom">Custom conditions (GeoIP, IP/CIDR, Device, Query, etc.)</option>
                    <option value="shlink_rule">Link to existing Shlink redirect rule on this short link</option>
                  </select>
                </label>

                {conditionSource === 'custom' ? (
                  <label className="flex flex-col gap-1 text-sm">
                    <span className="font-medium">Match logic</span>
                    <select
                      name="matchLogic"
                      value={matchLogic}
                      onChange={(e) => setMatchLogic(e.target.value as MatchLogic)}
                      disabled={isSubmitting}
                      className="h-10 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-main dark:bg-dm-main px-3 text-sm"
                    >
                      <option value="all">Match ALL conditions (AND)</option>
                      <option value="any">Match ANY condition (OR)</option>
                    </select>
                  </label>
                ) : (
                  <label className="flex flex-col gap-1 text-sm">
                    <span className="font-medium">Shlink redirect rule priority</span>
                    <select
                      name="shlinkRulePriority"
                      value={shlinkRulePriority}
                      onChange={(e) => setShlinkRulePriority(e.target.value)}
                      disabled={isSubmitting}
                      className="h-10 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-main dark:bg-dm-main px-3 text-sm"
                    >
                      <option value="0">Any redirect rule on this short link</option>
                      {selectedShortUrl?.redirectRules.map((r) => (
                        <option key={r.priority} value={String(r.priority)}>
                          Priority #{r.priority}: {r.summary}
                        </option>
                      ))}
                      {[1, 2, 3, 4, 5]
                        .filter((p) => !selectedShortUrl?.redirectRules.some((r) => r.priority === p))
                        .map((p) => (
                          <option key={p} value={String(p)}>
                            Priority #{p}
                          </option>
                        ))}
                    </select>
                  </label>
                )}
              </div>

              {conditionSource === 'custom' && (
                <div className="flex flex-col gap-y-2">
                  <div className="text-xs font-medium opacity-75">Conditions</div>
                  {conditions.map((cond, idx) => {
                    const meta = CONDITION_TYPE_OPTIONS.find((o) => o.value === cond.type);
                    return (
                      <div key={idx} className="flex flex-wrap items-center gap-2">
                        <select
                          value={cond.type}
                          onChange={(e) =>
                            updateCondition(idx, {
                              type: e.target.value as GateConditionType,
                              matchKey: undefined,
                            })
                          }
                          className="h-9 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-main dark:bg-dm-main px-2.5 text-sm"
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
                            onChange={(e) => updateCondition(idx, { matchKey: e.target.value })}
                            placeholder="Param name"
                            className="h-9 w-36 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-main dark:bg-dm-main px-2.5 text-sm"
                          />
                        )}

                        <input
                          type="text"
                          value={cond.matchValue}
                          onChange={(e) => updateCondition(idx, { matchValue: e.target.value })}
                          placeholder={meta?.placeholder ?? 'Value'}
                          className="h-9 flex-1 min-w-44 rounded-md border border-lm-input-border dark:border-dm-input-border bg-lm-main dark:bg-dm-main px-2.5 text-sm"
                        />

                        {conditions.length > 1 && (
                          <Button type="button" variant="secondary" onClick={() => removeCondition(idx)}>
                            Remove
                          </Button>
                        )}
                      </div>
                    );
                  })}
                  <div>
                    <Button type="button" variant="secondary" onClick={addCondition}>
                      + Add condition
                    </Button>
                  </div>
                </div>
              )}
            </div>
          )}

          <div className="flex items-center justify-between pt-2">
            <label className="flex items-center gap-2 cursor-pointer text-sm">
              <input
                type="checkbox"
                name="enabled"
                value="true"
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                disabled={isSubmitting}
                className="size-4"
              />
              <span>Rule enabled</span>
            </label>

            <div className="flex gap-2">
              {editingId && (
                <Button type="button" variant="secondary" onClick={resetForm} disabled={isSubmitting}>
                  Cancel edit
                </Button>
              )}
              <Button type="submit" disabled={isSubmitting}>
                {isSubmitting ? 'Saving...' : editingId ? 'Update rule' : 'Save rule'}
              </Button>
            </div>
          </div>
        </fetcher.Form>
      </SimpleCard>

      <SimpleCard title={`Configured Link Password Rules (${loaderData.rules.length})`}>
        {loaderData.rules.length === 0 ? (
          <p className="text-sm opacity-75">No link password rules configured yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left border-collapse">
              <thead>
                <tr className="border-b border-lm-border dark:border-dm-border opacity-75">
                  <th className="py-2 pr-3">Short code</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Mode</th>
                  <th className="py-2 pr-3">Condition</th>
                  <th className="py-2 pr-3">Hint</th>
                  <th className="py-2 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {loaderData.rules.map((rule) => (
                  <tr key={rule.id} className="border-b border-lm-border/60 dark:border-dm-border/60">
                    <td className="py-2.5 pr-3 font-mono font-medium">/{rule.shortCode}</td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={
                          'inline-block px-2 py-0.5 rounded text-xs font-medium ' +
                          (rule.enabled
                            ? 'bg-green-100 text-green-800 dark:bg-green-900/40 dark:text-green-300'
                            : 'bg-gray-200 text-gray-700 dark:bg-gray-800 dark:text-gray-400')
                        }
                      >
                        {rule.enabled ? 'Enabled' : 'Disabled'}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3">{formatModeLabel(rule.mode)}</td>
                    <td className="py-2.5 pr-3 font-mono text-xs">{formatRuleConditionSummary(rule)}</td>
                    <td className="py-2.5 pr-3 text-xs opacity-80">{rule.hint || '—'}</td>
                    <td className="py-2.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <Button type="button" variant="secondary" onClick={() => startEdit(rule)}>
                          Edit
                        </Button>
                        <fetcher.Form method="post" className="inline">
                          <input type="hidden" name="intent" value="toggle" />
                          <input type="hidden" name="id" value={rule.id} />
                          <input type="hidden" name="enabled" value={String(!rule.enabled)} />
                          <Button type="submit" variant="secondary" disabled={isSubmitting}>
                            {rule.enabled ? 'Disable' : 'Enable'}
                          </Button>
                        </fetcher.Form>
                        <fetcher.Form method="post" className="inline">
                          <input type="hidden" name="intent" value="delete" />
                          <input type="hidden" name="id" value={rule.id} />
                          <Button type="submit" variant="danger" disabled={isSubmitting}>
                            Delete
                          </Button>
                        </fetcher.Form>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SimpleCard>


      <SimpleCard title="风控白名单" bodyClassName="flex flex-col gap-y-5">
        <p className="text-sm opacity-80">
          Whitelisted IPs/CIDRs and requests carrying a valid <code>X-Gate-Bypass-Token</code> skip anti-brute-force
          lockouts (per-IP and distributed link-level). The short-link password is still required and verified.
          Failed passwords from these requests are not counted toward lockouts.
        </p>

        {fetcher.data && 'createdToken' in fetcher.data && fetcher.data.createdToken && (
          <div className="p-3 rounded-md bg-amber-50 dark:bg-amber-950/40 border border-amber-300 dark:border-amber-800 text-sm">
            <div className="font-medium mb-1">New bypass token (shown once)</div>
            <code className="break-all">{fetcher.data.createdToken}</code>
          </div>
        )}

        <div className="flex flex-col gap-y-3">
          <h3 className="text-sm font-medium">Whitelisted IPs / CIDRs</h3>
          <fetcher.Form method="post" className="flex flex-wrap items-end gap-2">
            <input type="hidden" name="intent" value="add_ip_whitelist" />
            <LabelledInput label="IP or CIDR" name="cidr" placeholder="203.0.113.10 or 203.0.113.0/24" required />
            <LabelledInput label="Note" name="note" placeholder="optional" />
            <Button type="submit" disabled={isSubmitting}>Add</Button>
          </fetcher.Form>
          {loaderData.ipWhitelist.length === 0 ? (
            <p className="text-sm opacity-70">No whitelisted IPs.</p>
          ) : (
            <ul className="flex flex-col gap-2">
              {loaderData.ipWhitelist.map((row) => (
                <li key={row.id} className="flex items-center justify-between gap-3 text-sm">
                  <span>
                    <code>{row.cidr}</code>
                    {row.note ? <span className="opacity-70"> — {row.note}</span> : null}
                  </span>
                  <fetcher.Form method="post">
                    <input type="hidden" name="intent" value="delete_ip_whitelist" />
                    <input type="hidden" name="id" value={row.id} />
                    <Button type="submit" variant="danger" disabled={isSubmitting}>Delete</Button>
                  </fetcher.Form>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="flex flex-col gap-y-3">
          <h3 className="text-sm font-medium">Backend bypass tokens</h3>
          <fetcher.Form method="post" className="flex flex-wrap items-end gap-2">
            <input type="hidden" name="intent" value="create_bypass_token" />
            <LabelledInput label="Label" name="label" placeholder="optional" />
            <LabelledInput label="Token (leave blank to generate)" name="token" placeholder="optional custom token" autoComplete="off" />
            <Button type="submit" disabled={isSubmitting}>Create token</Button>
          </fetcher.Form>
          {loaderData.bypassTokens.length === 0 ? (
            <p className="text-sm opacity-70">No bypass tokens.</p>
          ) : (
            <ul className="flex flex-col gap-2">
              {loaderData.bypassTokens.map((row) => (
                <li key={row.id} className="flex items-center justify-between gap-3 text-sm">
                  <span>
                    <code>{row.tokenPrefix}…</code>
                    {row.label ? <span className="opacity-70"> — {row.label}</span> : null}
                  </span>
                  <fetcher.Form method="post">
                    <input type="hidden" name="intent" value="delete_bypass_token" />
                    <input type="hidden" name="id" value={row.id} />
                    <Button type="submit" variant="danger" disabled={isSubmitting}>Revoke</Button>
                  </fetcher.Form>
                </li>
              ))}
            </ul>
          )}
        </div>
      </SimpleCard>

      <SimpleCard title={`Active Anti-Brute-Force Lockouts (${loaderData.lockouts.length})`}>
        {loaderData.lockouts.length === 0 ? (
          <p className="text-sm opacity-75">No IPs are currently rate-limited.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left border-collapse">
              <thead>
                <tr className="border-b border-lm-border dark:border-dm-border opacity-75">
                  <th className="py-2 pr-3">Client IP</th>
                  <th className="py-2 pr-3">Scope</th>
                  <th className="py-2 pr-3">Failed attempts</th>
                  <th className="py-2 pr-3">Locked until (UTC)</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {loaderData.lockouts.map((lock, idx) => (
                  <tr key={`${lock.clientIp}-${lock.shortCode ?? 'global'}-${idx}`} className="border-b border-lm-border/60 dark:border-dm-border/60">
                    <td className="py-2 pr-3 font-mono">{lock.kind === 'distributed' ? '全部来源' : lock.clientIp}</td>
                    <td className="py-2 pr-3">
                      {lock.kind === 'distributed'
                        ? `分布式防爆破（整条短链） /${lock.shortCode ?? ''}`
                        : lock.shortCode
                          ? `/${lock.shortCode}`
                          : 'Global IP'}
                    </td>
                    <td className="py-2 pr-3">{lock.failCount}</td>
                    <td className="py-2 pr-3 font-mono text-xs">{lock.lockedUntil}</td>
                    <td className="py-2 text-right">
                      {lock.kind === 'distributed' ? (
                        <fetcher.Form method="post" className="inline">
                          <input type="hidden" name="intent" value="clear_link_lock" />
                          <input type="hidden" name="shortCode" value={lock.shortCode ?? ''} />
                          <Button type="submit" variant="secondary" disabled={isSubmitting}>
                            Clear link lock
                          </Button>
                        </fetcher.Form>
                      ) : (
                        <fetcher.Form method="post" className="inline">
                          <input type="hidden" name="intent" value="unlock_ip" />
                          <input type="hidden" name="clientIp" value={lock.clientIp} />
                          <Button type="submit" variant="secondary" disabled={isSubmitting}>
                            Unlock IP
                          </Button>
                        </fetcher.Form>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SimpleCard>
    </div>
  );
}
