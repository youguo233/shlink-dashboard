import { describe, expect, it, vi } from 'vitest';
import type { ApiClientBuilder } from '../../app/api/apiClientBuilder.server';
import type { AuthHelper } from '../../app/auth/auth-helper.server';
import type { LinkPasswordsService } from '../../app/link-passwords/LinkPasswordsService.server';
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
