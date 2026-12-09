import { createCookie } from 'react-router';
import { env, isProd } from '../utils/env.server';

export type PasskeyChallengeType = 'registration' | 'authentication';

export type PasskeyChallengePayload = {
  challenge: string;
  type: PasskeyChallengeType;
  userPublicId?: string;
};

const challengeCookie = createCookie('shlink_dashboard_webauthn_challenge', {
  httpOnly: true,
  maxAge: 5 * 60, // 5 minutes
  path: '/',
  sameSite: 'lax',
  secrets: env.SHLINK_DASHBOARD_SESSION_SECRETS ?? ['s3cr3t1'],
  secure: isProd(),
});

export async function setPasskeyChallenge(payload: PasskeyChallengePayload): Promise<string> {
  return challengeCookie.serialize(payload);
}

export async function readPasskeyChallenge(
  request: Request,
  expectedType: PasskeyChallengeType,
): Promise<PasskeyChallengePayload | null> {
  const cookieHeader = request.headers.get('Cookie');
  const payload = await challengeCookie.parse(cookieHeader);
  if (!payload || typeof payload !== 'object') {
    return null;
  }

  const challenge = payload as PasskeyChallengePayload;
  if (!challenge.challenge || challenge.type !== expectedType) {
    return null;
  }

  return challenge;
}

export async function clearPasskeyChallenge(): Promise<string> {
  return challengeCookie.serialize('', { maxAge: 0 });
}
