import { describe, expect, it, vi } from 'vitest';
import type { ApiClientBuilder } from '../../app/api/apiClientBuilder.server';
import type { AuthHelper } from '../../app/auth/auth-helper.server';
import { LinkPasswordsService } from '../../app/link-passwords/LinkPasswordsService.server';
import { verifyLinkPassword } from '../../gate/password';
import { middleware as securityMiddleware } from '../../app/routes/security/manage-security';
import { action, loader } from '../../app/routes/server-link-passwords';
import type { ServersService } from '../../app/servers/ServersService.server';
import { ensureAdminMiddleware } from '../../app/middleware/middleware.server';

describe('server-link-passwords route permissions (feature vs admin security)', () => {
  const managedUserSession = {
    publicId: 'user-yu',
    username: 'yu',
    displayName: 'yu',
    role: 'managed-user' as const,
  };

  it('allows non-admin managed-user with server access to read and save link password rules', async () => {
    const authHelper = {
      getSession: vi.fn().mockResolvedValue(managedUserSession),
    } as unknown as AuthHelper;

    const serversService = {
      getByPublicIdAndUser: vi.fn().mockResolvedValue({ id: '1', publicId: 'srv-1', baseUrl: 'http://shlink:8080', apiKey: 'k' }),
    } as unknown as ServersService;

    const apiClientBuilder = vi.fn().mockReturnValue({
      getShortUrlRedirectRules: vi.fn().mockResolvedValue({
        redirectRules: [{ priority: 1, longUrl: 'https://example.com/cn', conditions: [{ type: 'geolocation-country-code', matchValue: 'CN' }] }],
      }),
    }) as unknown as ApiClientBuilder;

    const savedRule = {
      id: '10',
      shortCode: 'demo',
      enabled: true,
      mode: 'always' as const,
      conditionSource: 'none' as const,
      matchLogic: 'all' as const,
      conditions: [],
      shlinkRulePriority: null,
      hint: '内部密码',
      updatedAt: new Date().toISOString(),
    };

    const linkPasswordsService = {
      getRuleByShortCode: vi.fn().mockResolvedValue(savedRule),
      saveRule: vi.fn().mockResolvedValue(savedRule),
      deleteRuleByShortCode: vi.fn().mockResolvedValue(undefined),
    } as unknown as LinkPasswordsService;

    // GET ?shortCode=demo
    const getResp = await loader(
      {
        request: new Request('https://a-admin.hiyyg.com/server/srv-1/link-passwords?shortCode=demo'),
        params: { serverId: 'srv-1' },
        url: new URL('https://a-admin.hiyyg.com/server/srv-1/link-passwords?shortCode=demo'),
      } as any,
      serversService,
      apiClientBuilder,
      authHelper,
      linkPasswordsService,
    );
    expect(getResp.status).toBe(200);
    const getBody = (await getResp.json()) as { rule: { shortCode: string }; redirectRules: Array<{ priority: number }> };
    expect(getBody.rule.shortCode).toBe('demo');
    expect(getBody.redirectRules[0].priority).toBe(1);

    // POST save
    const postResp = await action(
      {
        request: new Request('https://a-admin.hiyyg.com/server/srv-1/link-passwords', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            intent: 'save',
            shortCode: 'demo',
            password: 'secret',
            enabled: true,
            mode: 'always',
            hint: '内部密码',
          }),
        }),
        params: { serverId: 'srv-1' },
        url: new URL('https://a-admin.hiyyg.com/server/srv-1/link-passwords'),
      } as any,
      serversService,
      authHelper,
      linkPasswordsService,
    );
    expect(postResp.status).toBe(200);
    const postBody = (await postResp.json()) as { ok: boolean; rule: { shortCode: string } };
    expect(postBody.ok).toBe(true);
    expect(postBody.rule.shortCode).toBe('demo');

    // POST delete
    const delResp = await action(
      {
        request: new Request('https://a-admin.hiyyg.com/server/srv-1/link-passwords', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ intent: 'delete', shortCode: 'demo' }),
        }),
        params: { serverId: 'srv-1' },
        url: new URL('https://a-admin.hiyyg.com/server/srv-1/link-passwords'),
      } as any,
      serversService,
      authHelper,
      linkPasswordsService,
    );
    expect(delResp.status).toBe(200);
    expect(linkPasswordsService.deleteRuleByShortCode).toHaveBeenCalledWith('demo');
  });

  it('rejects unauthenticated requests with 403 and unauthorized server access with 404', async () => {
    const noAuth = { getSession: vi.fn().mockResolvedValue(null) } as unknown as AuthHelper;
    const serversService = {
      getByPublicIdAndUser: vi.fn().mockRejectedValue(new Error('not found')),
    } as unknown as ServersService;
    const linkPasswordsService = {} as LinkPasswordsService;

    const r403 = await loader(
      {
        request: new Request('https://a-admin.hiyyg.com/server/srv-1/link-passwords'),
        params: { serverId: 'srv-1' },
        url: new URL('https://a-admin.hiyyg.com/server/srv-1/link-passwords'),
      } as any,
      serversService,
      vi.fn() as unknown as ApiClientBuilder,
      noAuth,
      linkPasswordsService,
    );
    expect(r403.status).toBe(403);

    const withAuth = { getSession: vi.fn().mockResolvedValue(managedUserSession) } as unknown as AuthHelper;
    const r404 = await loader(
      {
        request: new Request('https://a-admin.hiyyg.com/server/other/link-passwords'),
        params: { serverId: 'other' },
        url: new URL('https://a-admin.hiyyg.com/server/other/link-passwords'),
      } as any,
      serversService,
      vi.fn() as unknown as ApiClientBuilder,
      withAuth,
      linkPasswordsService,
    );
    expect(r404.status).toBe(404);
  });

  it('keeps /manage-security (Turnstile & Risk Control) admin-only', () => {
    expect(securityMiddleware).toContain(ensureAdminMiddleware);
  });
});


describe('LinkPasswordsService.syncRedirectRulePasswords', () => {
  function createFakeEm() {
    let rows: any[] = [];
    let pendingRemoved: any[] = [];
    let pendingAdded: any[] = [];
    const em = {
      async find(_entity: unknown, where: { shortCode?: string }) {
        return rows.filter((r) => !where?.shortCode || r.shortCode === where.shortCode);
      },
      remove(row: any) {
        pendingRemoved.push(row);
      },
      create(_entity: unknown, data: any) {
        return { ...data, id: String(Math.random()) };
      },
      persist(row: any) {
        pendingAdded.push(row);
      },
      async flush() {
        if (pendingRemoved.length > 0) {
          rows = rows.filter((r) => !pendingRemoved.includes(r));
          pendingRemoved = [];
        }
        if (pendingAdded.length > 0) {
          rows.push(...pendingAdded);
          pendingAdded = [];
        }
      },
      _getRows: () => rows,
    };
    return em;
  }

  it('preserves password hashes across rule reorders and deletes removed rules', async () => {
    const em = createFakeEm();
    const svc = new LinkPasswordsService(em as any);

    // Initial sync: Rule #1 requires 'alpha', Rule #2 bypasses
    const first = await svc.syncRedirectRulePasswords('fb', [
      { rulePriority: 1, action: 'require_password', password: 'alpha', hint: 'first' },
      { rulePriority: 2, action: 'bypass_link_password' },
    ]);
    expect(first).toEqual([
      { rulePriority: 1, action: 'require_password', hasPassword: true, hint: 'first', enabled: true },
      { rulePriority: 2, action: 'bypass_link_password', hasPassword: false, hint: '', enabled: true },
    ]);
    const originalHash = em._getRows().find((r) => r.rulePriority === 1).passwordHash;
    expect(verifyLinkPassword('alpha', originalHash)).toBe(true);

    // Reorder: old Rule #1 moves to priority #2 (without re-entering password), old Rule #2 deleted, new Rule #1 added
    const second = await svc.syncRedirectRulePasswords('fb', [
      { rulePriority: 1, action: 'require_password', password: 'beta', hint: 'new-first' },
      { rulePriority: 2, action: 'require_password', keepExistingFromPriority: 1, hint: 'moved-second' },
    ]);
    expect(second).toEqual([
      { rulePriority: 1, action: 'require_password', hasPassword: true, hint: 'new-first', enabled: true },
      { rulePriority: 2, action: 'require_password', hasPassword: true, hint: 'moved-second', enabled: true },
    ]);
    const rowsAfterReorder = em._getRows();
    expect(rowsAfterReorder).toHaveLength(2);
    expect(rowsAfterReorder.find((r) => r.rulePriority === 2).passwordHash).toBe(originalHash);
    expect(verifyLinkPassword('beta', rowsAfterReorder.find((r) => r.rulePriority === 1).passwordHash)).toBe(true);

    // Removing all rules deletes stale rows
    const cleared = await svc.syncRedirectRulePasswords('fb', []);
    expect(cleared).toEqual([]);
    expect(em._getRows()).toHaveLength(0);
  });

  it('exposes redirectRulePasswords on GET and sync-redirect-rule-passwords on POST', async () => {
    const authHelper = {
      getSession: vi.fn().mockResolvedValue({ publicId: 'u1', username: 'yu', displayName: 'yu', role: 'managed-user' }),
    } as unknown as AuthHelper;
    const serversService = {
      getByPublicIdAndUser: vi.fn().mockResolvedValue({ id: '1', publicId: 'srv-1', baseUrl: 'http://shlink:8080', apiKey: 'k' }),
    } as unknown as ServersService;
    const apiClientBuilder = vi.fn().mockReturnValue({
      getShortUrlRedirectRules: vi.fn().mockResolvedValue({ redirectRules: [] }),
    }) as unknown as ApiClientBuilder;

    const synced = [{ rulePriority: 1, action: 'require_password' as const, hasPassword: true, hint: 'h', enabled: true }];
    const linkPasswordsService = {
      getRuleByShortCode: vi.fn().mockResolvedValue(null),
      listRedirectRulePasswords: vi.fn().mockResolvedValue(synced),
      syncRedirectRulePasswords: vi.fn().mockResolvedValue(synced),
    } as unknown as LinkPasswordsService;

    const getResp = await loader(
      {
        request: new Request('https://a-admin.hiyyg.com/server/srv-1/link-passwords?shortCode=fb'),
        params: { serverId: 'srv-1' },
        url: new URL('https://a-admin.hiyyg.com/server/srv-1/link-passwords?shortCode=fb'),
      } as any,
      serversService,
      apiClientBuilder,
      authHelper,
      linkPasswordsService,
    );
    expect(getResp.status).toBe(200);
    const getBody = (await getResp.json()) as { redirectRulePasswords: typeof synced };
    expect(getBody.redirectRulePasswords).toEqual(synced);

    const postResp = await action(
      {
        request: new Request('https://a-admin.hiyyg.com/server/srv-1/link-passwords', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            intent: 'sync-redirect-rule-passwords',
            shortCode: 'fb',
            rules: [{ rulePriority: 1, action: 'require_password', password: 'abc', hint: 'h' }],
          }),
        }),
        params: { serverId: 'srv-1' },
        url: new URL('https://a-admin.hiyyg.com/server/srv-1/link-passwords'),
      } as any,
      serversService,
      authHelper,
      linkPasswordsService,
    );
    expect(postResp.status).toBe(200);
    const postBody = (await postResp.json()) as { ok: boolean; redirectRulePasswords: typeof synced };
    expect(postBody.ok).toBe(true);
    expect(postBody.redirectRulePasswords).toEqual(synced);
  });
});
