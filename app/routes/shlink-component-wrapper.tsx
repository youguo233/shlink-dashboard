import type { Settings } from '@shlinkio/shlink-web-component/settings';
import type { ReactNode } from 'react';
import { useEffect, useRef, useState } from 'react';
import type { LoaderFunctionArgs, ShouldRevalidateFunctionArgs } from 'react-router';
import { href } from 'react-router';
import { ShlinkApiProxyClient } from '../api/ShlinkApiProxyClient.client';
import { AuthHelper } from '../auth/auth-helper.server';
import { ShlinkVersionsContainer } from '../common/ShlinkVersionsContainer';
import { serverContainer } from '../container/container.server';
import type { PendingCreatePasswordConfig } from '../link-passwords/LinkPasswordIntegrations.client';
import {
  DEFAULT_PENDING_CONFIG,
  LinkPasswordIntegrations,
  saveShortCodePassword,
} from '../link-passwords/LinkPasswordIntegrations.client';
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
