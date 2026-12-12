import { Button, LabelledInput, LabelledRevealablePasswordInput, SimpleCard } from '@shlinkio/shlink-frontend-kit';
import type { ActionFunctionArgs, LoaderFunctionArgs } from 'react-router';
import { useFetcher } from 'react-router';
import { serverContainer } from '../../container/container.server';
import {
  TurnstileService,
  TurnstileVerificationError,
} from '../../turnstile/TurnstileService.server';
import type { RouteComponentProps } from '../types';
import type { Route } from './+types/turnstile-settings';

export async function loader(
  _args: LoaderFunctionArgs,
  turnstileService: TurnstileService = serverContainer[TurnstileService.name],
) {
  return turnstileService.getAdminConfig();
}

export async function action(
  { request }: ActionFunctionArgs,
  turnstileService: TurnstileService = serverContainer[TurnstileService.name],
) {
  const formData = await request.formData();
  const enabled = formData.get('enabled') === 'on' || formData.get('enabled') === 'true';
  const siteKeyValue = formData.get('siteKey');
  const secretKeyValue = formData.get('secretKey');
  const siteKey = typeof siteKeyValue === 'string' ? siteKeyValue : '';
  const secretKeyRaw = typeof secretKeyValue === 'string' ? secretKeyValue : '';

  try {
    const config = await turnstileService.saveAdminConfig({
      enabled,
      siteKey,
      secretKey: secretKeyRaw,
    });
    return { status: 'success' as const, config };
  } catch (e) {
    if (e instanceof TurnstileVerificationError) {
      return { status: 'error' as const, message: e.message };
    }
    throw e;
  }
}

export default function TurnstileSettingsPage({ loaderData }: RouteComponentProps<Route.ComponentProps>) {
  const { Form, state, data } = useFetcher<typeof action>();
  const isSaving = state !== 'idle';
  const config = data?.status === 'success' ? data.config : loaderData;

  return (
    <Form method="post" className="flex flex-col gap-y-4 max-w-2xl">
      <SimpleCard title="Cloudflare Turnstile" bodyClassName="flex flex-col gap-y-4">
        <p className="text-sm opacity-80">
          Protect password login with Cloudflare Turnstile. Passkey login is not affected. Leave disabled until
          you have created a Turnstile widget for this dashboard domain and entered both keys below.
        </p>

        <label className="flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            name="enabled"
            value="true"
            defaultChecked={config.enabled}
            key={'enabled-' + String(config.enabled)}
            disabled={isSaving}
            className="size-4"
          />
          <span>Enable Turnstile on password login</span>
        </label>

        <LabelledInput
          label="Site key"
          name="siteKey"
          defaultValue={config.siteKey}
          key={'siteKey-' + config.siteKey}
          disabled={isSaving}
          autoComplete="off"
        />

        <div className="flex flex-col gap-1">
          <LabelledRevealablePasswordInput
            label="Secret key"
            name="secretKey"
            disabled={isSaving}
            autoComplete="off"
            placeholder={config.secretConfigured ? 'Leave blank to keep the current secret' : 'Enter secret key'}
          />
          <p className="text-sm opacity-70" data-testid="secret-status">
            {config.secretConfigured
              ? 'A secret key is already saved. Leave the field blank to keep it, or enter a new value to replace it.'
              : 'No secret key saved yet.'}
          </p>
        </div>
      </SimpleCard>

      <div className="flex justify-end gap-2">
        <Button type="submit" disabled={isSaving}>
          {isSaving ? 'Saving...' : 'Save'}
        </Button>
      </div>

      {data?.status === 'success' && (
        <div className="text-sm text-green-700 dark:text-green-400" data-testid="save-success">
          Turnstile settings saved.
        </div>
      )}
      {data?.status === 'error' && (
        <div className="text-danger" data-testid="save-error">
          {data.message}
        </div>
      )}
    </Form>
  );
}
