import { env, isProd } from '../utils/env.server';

export type PasskeyConfig = {
  rpName: string;
  rpID: string;
  origin: string;
};

/**
 * Resolve WebAuthn RP ID and expected origin.
 * Passkeys bind to a domain and require HTTPS outside localhost.
 */
export function getPasskeyConfig(): PasskeyConfig {
  const rpID = env.SHLINK_DASHBOARD_PASSKEY_RP_ID ?? (isProd() ? undefined : 'localhost');
  const origin = env.SHLINK_DASHBOARD_PASSKEY_ORIGIN ?? (isProd() ? undefined : 'http://localhost:3005');

  if (!rpID || !origin) {
    throw new Error(
      'Passkeys require SHLINK_DASHBOARD_PASSKEY_RP_ID and SHLINK_DASHBOARD_PASSKEY_ORIGIN in production',
    );
  }

  return {
    rpName: env.SHLINK_DASHBOARD_PASSKEY_RP_NAME ?? 'Shlink dashboard',
    rpID,
    origin,
  };
}
