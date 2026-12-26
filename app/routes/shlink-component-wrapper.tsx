import type { Settings } from '@shlinkio/shlink-web-component/settings';
import type { ReactNode } from 'react';
import { useEffect, useRef, useState } from 'react';
import type { LoaderFunctionArgs, ShouldRevalidateFunctionArgs } from 'react-router';
import { href } from 'react-router';
import { ShlinkApiProxyClient } from '../api/ShlinkApiProxyClient.client';
import { AuthHelper } from '../auth/auth-helper.server';
import { ShlinkVersionsContainer } from '../common/ShlinkVersionsContainer';
import { serverContainer } from '../container/container.server';
import type {
  PendingCreatePasswordConfig,
  RulePasswordDraft,
} from '../link-passwords/LinkPasswordIntegrations';
import {
  DEFAULT_PENDING_CONFIG,
  fetchRedirectRulePasswords,
  LinkPasswordIntegrations,
  saveShortCodePassword,
  syncRedirectRulePasswords,
} from '../link-passwords/LinkPasswordIntegrations';
import { SettingsService } from '../settings/SettingsService.server';
import { TagsService } from '../tags/TagsService.server';
import { TagsStorage } from '../tags/TagsStorage.client';
import type { Route } from './+types/shlink-component-wrapper';
import type { RouteComponentProps } from './types';

export async function loader(
  { request, params, url }: LoaderFunctionArgs,
  tagsService: TagsService = serverContainer[TagsService.name],
  settingsService: SettingsService = serverContainer[SettingsService.name],
  authHelper: AuthHelper = serverContainer[AuthHelper.name],
): Promise<{ settings: Settings; tagColors: Record<string, string> }> {
  const { serverId: serverPublicId } = params;
  const { publicId } = await authHelper.getSession(request, url, '/login');
  const [tagColors, settings] = await Promise.all([
    tagsService.tagColors({ userPublicId: publicId, serverPublicId }),
    settingsService.userSettings(publicId),
  ]);

  return { settings, tagColors };
}

export function shouldRevalidate({
  currentParams,
  nextParams,
  defaultShouldRevalidate,
}: ShouldRevalidateFunctionArgs): boolean {
  // Do not revalidate when navigating inside the same server, as new settings/tagColors references would re-create
  // ShlinkWebComponent and refetch mercure info and health.
  return currentParams.serverId !== nextParams.serverId && defaultShouldRevalidate;
}

export default function ShlinkWebComponentContainer({ params, loaderData }: RouteComponentProps<Route.ComponentProps>) {
  const [component, setComponent] = useState<ReactNode>(null);
  const { settings, tagColors } = loaderData;
  const { serverId } = params;
  const [serverVersion, setServerVersion] = useState<string>();
  const containerRef = useRef<HTMLDivElement | null>(null);

  const [pendingCreateConfig, setPendingCreateConfig] = useState<PendingCreatePasswordConfig>(DEFAULT_PENDING_CONFIG);
  const pendingCreateConfigRef = useRef<PendingCreatePasswordConfig>(DEFAULT_PENDING_CONFIG);
  const [createStatusBanner, setCreateStatusBanner] = useState<{ type: 'success' | 'error'; message: string } | null>(
    null,
  );

  const handlePendingConfigChange = (next: PendingCreatePasswordConfig) => {
    pendingCreateConfigRef.current = next;
    setPendingCreateConfig(next);
  };

  useEffect(() => {
    if (!serverId) {
      return;
    }

    const prefix = href('/server/:serverId', { serverId });
    const apiClient = new ShlinkApiProxyClient(serverId);

    // Intercept createShortUrl so optional Password protection configured on the Create short URL page
    // is saved automatically for the newly created shortCode.
    const originalCreateShortUrl = apiClient.createShortUrl.bind(apiClient);
    apiClient.createShortUrl = async (...args) => {
      const result = await originalCreateShortUrl(...args);
      const pending = pendingCreateConfigRef.current;
      if (pending.enabled && pending.password.trim() && result?.shortCode) {
        try {
          await saveShortCodePassword(serverId, {
            shortCode: result.shortCode,
            password: pending.password,
            enabled: true,
            mode: pending.mode,
            conditionSource: pending.mode === 'always' ? 'none' : pending.conditionSource,
            matchLogic: pending.matchLogic,
            conditions: pending.conditions,
            shlinkRulePriority: null,
            hint: pending.hint,
          });
          setCreateStatusBanner({
            type: 'success',
            message: `Password protection saved for /${result.shortCode}.`,
          });
          handlePendingConfigChange(DEFAULT_PENDING_CONFIG);
        } catch (e) {
          setCreateStatusBanner({
            type: 'error',
            message: `Short URL /${result.shortCode} created, but failed to save password: ${
              e instanceof Error ? e.message : 'unknown error'
            }`,
          });
        }
      }
      return result;
    };


    // Hydrate per-redirect-rule passwords when loading redirect rules for a short URL,
    // and sync per-rule passwords whenever the user clicks "Save rules".
    const syncedRuleMeta = new WeakMap<object, { sourcePriority: number; hasExistingPassword: boolean }>();
    const originalGetRedirectRules = apiClient.getShortUrlRedirectRules.bind(apiClient);
    apiClient.getShortUrlRedirectRules = async (shortUrl) => {
      const [result, rulePasswords] = await Promise.all([
        originalGetRedirectRules(shortUrl),
        fetchRedirectRulePasswords(serverId, shortUrl.shortCode).catch(() => []),
      ]);
      const pwdByPriority = new Map(rulePasswords.map((p) => [p.rulePriority, p]));
      const hydratedRules = (result.redirectRules ?? []).map((rule) => {
        const pw = pwdByPriority.get(rule.priority);
        if (!pw || !pw.enabled) return rule;
        const draft: RulePasswordDraft = {
          action: pw.action,
          hasExistingPassword: pw.hasPassword,
          sourcePriority: pw.rulePriority,
          password: '',
          hint: pw.hint ?? '',
        };
        return Object.assign({}, rule, { __hiyygPwd: draft });
      });
      return { ...result, redirectRules: hydratedRules };
    };

    const originalSetRedirectRules = apiClient.setShortUrlRedirectRules.bind(apiClient);
    apiClient.setShortUrlRedirectRules = async (shortUrl, data) => {
      const rawRules = (data.redirectRules ?? []) as Array<
        (typeof data.redirectRules)[number] & { __hiyygPwd?: RulePasswordDraft | null }
      >;
      const passwordItems = rawRules.flatMap((rule, idx) => {
        const pwd = rule.__hiyygPwd;
        if (!pwd) return [];
        const tracked = syncedRuleMeta.get(rule);
        return [
          {
            rulePriority: idx + 1,
            action: pwd.action,
            password: pwd.password,
            keepExistingFromPriority: tracked?.sourcePriority ?? pwd.sourcePriority ?? null,
            hint: pwd.hint ?? '',
            enabled: true,
          },
        ];
      });

      const cleanRules = rawRules.map(({ __hiyygPwd: _ignored, ...rest }) => rest);
      const saved = await originalSetRedirectRules(shortUrl, { ...data, redirectRules: cleanRules });
      await syncRedirectRulePasswords(serverId, shortUrl.shortCode, passwordItems);

      // Update tracked sourcePriority so consecutive saves without reload preserve hashes across reorders
      rawRules.forEach((rule, idx) => {
        const pwd = rule.__hiyygPwd;
        if (!pwd) return;
        const hasExistingPassword = pwd.action === 'require_password';
        syncedRuleMeta.set(rule, { sourcePriority: idx + 1, hasExistingPassword });
        if (Object.isExtensible(pwd) && !Object.isFrozen(pwd)) {
          pwd.sourcePriority = idx + 1;
          pwd.hasExistingPassword = hasExistingPassword;
          pwd.password = '';
        }
      });

      return saved;
    };

    Promise.all([
      // Just by importing shlink-web-component, some dependencies (like `leaflet`) try to access the window object.
      // That won't work while SSRing, so we need to dynamically import as a side effect, which will happen in the
      // client only
      import('@shlinkio/shlink-web-component'),
      apiClient.health(),
    ])
      .then(([{ ShlinkWebComponent, ShlinkSidebarVisibilityProvider, ShlinkSidebarToggleButton }, { version }]) => {
        setServerVersion(version);
        setComponent(
          <ShlinkSidebarVisibilityProvider>
            <ShlinkSidebarToggleButton className="fixed top-3.5 left-2 z-1035" />
            <ShlinkWebComponent
              serverVersion={version as any}
              apiClient={apiClient}
              routesPrefix={prefix}
              settings={settings}
              tagColorsStorage={new TagsStorage(tagColors, `${prefix}/tags/colors`)}
              autoSidebarToggle={false}
            />
          </ShlinkSidebarVisibilityProvider>,
        );
      })
      .catch(() => {});
  }, [serverId, settings, tagColors]);

  return (
    <>
      <div className="grow" ref={containerRef}>
        {component}
        {serverId && (
          <LinkPasswordIntegrations
            serverId={serverId}
            containerRef={containerRef}
            pendingCreateConfigRef={pendingCreateConfigRef}
            pendingCreateConfig={pendingCreateConfig}
            onPendingConfigChange={handlePendingConfigChange}
            createStatusBanner={createStatusBanner}
          />
        )}
      </div>
      <ShlinkVersionsContainer serverVersion={serverVersion} />
    </>
  );
}
