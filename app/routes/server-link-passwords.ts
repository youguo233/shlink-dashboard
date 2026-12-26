import { ErrorType } from '@shlinkio/shlink-js-sdk/api-contract';
import type { ActionFunctionArgs, LoaderFunctionArgs } from 'react-router';
import type { ConditionSource, GateCondition, GateMode, MatchLogic } from '../../gate/conditions';
import type { ApiClientBuilder } from '../api/apiClientBuilder.server';
import { AuthHelper } from '../auth/auth-helper.server';
import { serverContainer } from '../container/container.server';
import type { SyncRedirectRulePasswordItem } from '../link-passwords/LinkPasswordsService.server';
import {
  LinkPasswordsService,
  LinkPasswordValidationError,
} from '../link-passwords/LinkPasswordsService.server';
import { ServersService } from '../servers/ServersService.server';
import { problemDetails } from '../utils/response.server';

export type ServerRedirectRuleSummary = {
  priority: number;
  longUrl: string;
  summary: string;
};

async function requireServerAccess(
  request: Request,
  url: URL,
  serverId: string | undefined,
  authHelper: AuthHelper,
  serversService: ServersService,
) {
  const sessionData = await authHelper.getSession(request, url);
  if (!sessionData) {
    return {
      ok: false as const,
      errorResponse: problemDetails({
        status: 403,
        type: 'https://shlink.io/api/error/access-denied',
        title: 'Access denied',
        detail: 'You need to log in to manage short link passwords.',
      }),
    };
  }

  try {
    const server = await serversService.getByPublicIdAndUser(serverId ?? '', sessionData.publicId);
    return { ok: true as const, server, sessionData };
  } catch {
    return {
      ok: false as const,
      errorResponse: problemDetails({
        status: 404,
        type: ErrorType.NOT_FOUND,
        title: 'Server not found',
        detail: `Server with ID ${serverId ?? ''} not found`,
      }),
    };
  }
}

export async function loader(
  { request, params, url }: LoaderFunctionArgs,
  serversService: ServersService = serverContainer[ServersService.name],
  apiClientBuilder: ApiClientBuilder = serverContainer.apiClientBuilder,
  authHelper: AuthHelper = serverContainer[AuthHelper.name],
  linkPasswordsService: LinkPasswordsService = serverContainer[LinkPasswordsService.name],
) {
  const auth = await requireServerAccess(request, url, params.serverId, authHelper, serversService);
  if (!auth.ok) {
    return auth.errorResponse;
  }

  const shortCode = url.searchParams.get('shortCode')?.trim();
  if (shortCode) {
    const [rule, redirectRulePasswords] = await Promise.all([
      linkPasswordsService.getRuleByShortCode(shortCode),
      typeof linkPasswordsService.listRedirectRulePasswords === 'function'
        ? linkPasswordsService.listRedirectRulePasswords(shortCode)
        : Promise.resolve([]),
    ]);
    const redirectRules: ServerRedirectRuleSummary[] = [];
    try {
      const client = apiClientBuilder(auth.server);
      const list = await client.getShortUrlRedirectRules({ shortCode });
      for (const r of list.redirectRules ?? []) {
        const summary = r.conditions
          .map((c: { type: string; matchKey?: string | null; matchValue?: string | null }) =>
            `${c.type}:${c.matchKey ? `${c.matchKey}=` : ''}${c.matchValue ?? ''}`,
          )
          .join(' & ');
        redirectRules.push({
          priority: r.priority,
          longUrl: r.longUrl,
          summary: summary || r.longUrl,
        });
      }
    } catch {
      // Short URL might not exist yet or have no redirect rules
    }
    return Response.json({ rule, redirectRules, redirectRulePasswords });
  }

  const rules = await linkPasswordsService.listRules();
  return Response.json({ rules });
}

export async function action(
  { request, params, url }: ActionFunctionArgs,
  serversService: ServersService = serverContainer[ServersService.name],
  authHelper: AuthHelper = serverContainer[AuthHelper.name],
  linkPasswordsService: LinkPasswordsService = serverContainer[LinkPasswordsService.name],
) {
  const auth = await requireServerAccess(request, url, params.serverId, authHelper, serversService);
  if (!auth.ok) {
    return auth.errorResponse;
  }

  let body: Record<string, unknown>;
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    return Response.json({ error: 'Invalid JSON body.' }, { status: 400 });
  }

  const intent = String(body.intent ?? 'save');

  try {
    if (intent === 'save') {
      const conditions = Array.isArray(body.conditions) ? (body.conditions as GateCondition[]) : [];
      const priorityRaw = body.shlinkRulePriority;
      const shlinkRulePriority =
        priorityRaw === null || priorityRaw === undefined || priorityRaw === '' ? null : Number(priorityRaw);

      const saved = await linkPasswordsService.saveRule({
        id: typeof body.id === 'string' && body.id.trim() ? body.id.trim() : undefined,
        shortCode: String(body.shortCode ?? ''),
        password: typeof body.password === 'string' ? body.password : undefined,
        enabled: body.enabled !== false,
        mode: String(body.mode ?? 'always') as GateMode,
        conditionSource: String(body.conditionSource ?? 'none') as ConditionSource,
        matchLogic: String(body.matchLogic ?? 'all') as MatchLogic,
        conditions,
        shlinkRulePriority,
        hint: String(body.hint ?? ''),
      });
      return Response.json({ ok: true, rule: saved });
    }

    if (intent === 'toggle') {
      const id = String(body.id ?? '');
      const enabled = Boolean(body.enabled);
      await linkPasswordsService.toggleRule(id, enabled);
      return Response.json({ ok: true });
    }

    if (intent === 'sync-redirect-rule-passwords') {
      const shortCode = String(body.shortCode ?? '');
      const rules = Array.isArray(body.rules) ? (body.rules as SyncRedirectRulePasswordItem[]) : [];
      const redirectRulePasswords = await linkPasswordsService.syncRedirectRulePasswords(shortCode, rules);
      return Response.json({ ok: true, redirectRulePasswords });
    }

    if (intent === 'delete') {
      if (typeof body.id === 'string' && body.id.trim()) {
        await linkPasswordsService.deleteRule(body.id.trim());
      } else if (typeof body.shortCode === 'string' && body.shortCode.trim()) {
        await linkPasswordsService.deleteRuleByShortCode(body.shortCode.trim());
      }
      return Response.json({ ok: true });
    }

    return Response.json({ error: 'Unknown action.' }, { status: 400 });
  } catch (e) {
    if (e instanceof LinkPasswordValidationError) {
      return Response.json({ error: e.message }, { status: 400 });
    }
    throw e;
  }
}
