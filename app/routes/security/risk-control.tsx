import { Button, LabelledInput, SimpleCard } from '@shlinkio/shlink-frontend-kit';
import type { ActionFunctionArgs, LoaderFunctionArgs } from 'react-router';
import { useFetcher } from 'react-router';
import { serverContainer } from '../../container/container.server';
import {
  LinkPasswordsService,
  LinkPasswordValidationError,
} from '../../link-passwords/LinkPasswordsService.server';
import type { RouteComponentProps } from '../types';
import type { Route } from './+types/risk-control';

export async function loader(
  _args: LoaderFunctionArgs,
  linkPasswordsService: LinkPasswordsService = serverContainer[LinkPasswordsService.name],
) {
  const [lockouts, ipWhitelist, bypassTokens] = await Promise.all([
    linkPasswordsService.listActiveLockouts(),
    linkPasswordsService.listIpWhitelist(),
    linkPasswordsService.listBypassTokens(),
  ]);

  return { lockouts, ipWhitelist, bypassTokens };
}

export async function action(
  { request }: ActionFunctionArgs,
  linkPasswordsService: LinkPasswordsService = serverContainer[LinkPasswordsService.name],
) {
  const formData = await request.formData();
  const intent = String(formData.get('intent') ?? '');

  try {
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

    if (intent === 'unlock_ip') {
      const clientIp = String(formData.get('clientIp') ?? '');
      await linkPasswordsService.unlockIp(clientIp);
      return { status: 'success' as const, message: `Unlocked IP ${clientIp}.` };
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

export default function RiskControlPage({ loaderData }: RouteComponentProps<Route.ComponentProps>) {
  const fetcher = useFetcher<typeof action>();
  const isSubmitting = fetcher.state !== 'idle';

  return (
    <div className="flex flex-col gap-y-6 max-w-5xl">
      <div className="p-3 rounded-md border border-lm-border dark:border-dm-border bg-black/[0.02] dark:bg-white/[0.02] text-sm opacity-85">
        Short-link password protection is a regular feature available to all users with server access — configure it
        directly when creating a short URL, from the short URL <code>...</code> menu, or on the Manage redirect rules
        page. This Security page is admin-only for anti-brute-force risk control and whitelists.
      </div>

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

      <SimpleCard title="风控白名单 (Risk Control Whitelist)" bodyClassName="flex flex-col gap-y-5">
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
          <p className="text-sm opacity-75">No IPs or short links are currently rate-limited.</p>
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
