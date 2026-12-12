import type { EntityManager } from '@mikro-orm/core';
import { TurnstileSettings } from '../entities/TurnstileSettings';

const SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';

export type TurnstilePublicConfig =
  | { required: false }
  | { required: true; siteKey: string };

export type TurnstileAdminConfig = {
  enabled: boolean;
  siteKey: string;
  secretConfigured: boolean;
};

export type TurnstileSaveInput = {
  enabled: boolean;
  siteKey: string;
  /** When empty/undefined, keep the existing secret */
  secretKey?: string;
};

export class TurnstileVerificationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TurnstileVerificationError';
  }
}

export class TurnstileService {
  readonly #em: EntityManager;

  constructor(em: EntityManager) {
    this.#em = em;
  }

  async getOrCreateSettings(): Promise<TurnstileSettings> {
    let settings = await this.#em.findOne(TurnstileSettings, { id: '1' });
    if (!settings) {
      settings = this.#em.create(TurnstileSettings, {
        enabled: false,
        siteKey: '',
        secretKey: '',
        updatedAt: new Date(),
      });
      await this.#em.persist(settings).flush();
    }
    return settings;
  }

  /**
   * Turnstile is enforced only when an admin has enabled it and both keys are present.
   * Otherwise password login behaves exactly as before.
   */
  isEnforced(settings: TurnstileSettings): boolean {
    return settings.enabled && Boolean(settings.siteKey) && Boolean(settings.secretKey);
  }

  async getPublicConfig(): Promise<TurnstilePublicConfig> {
    const settings = await this.getOrCreateSettings();
    if (!this.isEnforced(settings)) {
      return { required: false };
    }
    return { required: true, siteKey: settings.siteKey };
  }

  async getAdminConfig(): Promise<TurnstileAdminConfig> {
    const settings = await this.getOrCreateSettings();
    return {
      enabled: settings.enabled,
      siteKey: settings.siteKey,
      secretConfigured: Boolean(settings.secretKey),
    };
  }

  async saveAdminConfig(input: TurnstileSaveInput): Promise<TurnstileAdminConfig> {
    const settings = await this.getOrCreateSettings();
    const nextSecret = input.secretKey?.trim() ? input.secretKey.trim() : settings.secretKey;
    const nextSiteKey = input.siteKey.trim();

    if (input.enabled && (!nextSiteKey || !nextSecret)) {
      throw new TurnstileVerificationError(
        'Site key and secret key are required before enabling Cloudflare Turnstile.',
      );
    }

    settings.enabled = input.enabled;
    settings.siteKey = nextSiteKey;
    if (input.secretKey?.trim()) {
      settings.secretKey = input.secretKey.trim();
    }
    settings.updatedAt = new Date();
    await this.#em.flush();

    return this.getAdminConfig();
  }

  /**
   * Verify a password-login Turnstile token when enforcement is active.
   * Fail closed if siteverify cannot be reached.
   */
  async verifyPasswordLoginToken(token: string | null | undefined, remoteIp?: string | null): Promise<void> {
    const settings = await this.getOrCreateSettings();
    if (!this.isEnforced(settings)) {
      return;
    }

    if (!token?.trim()) {
      throw new TurnstileVerificationError('Captcha verification is required.');
    }

    let response: Response;
    try {
      const body = new URLSearchParams();
      body.set('secret', settings.secretKey);
      body.set('response', token.trim());
      if (remoteIp) {
        body.set('remoteip', remoteIp);
      }

      response = await fetch(SITEVERIFY_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body,
      });
    } catch {
      throw new TurnstileVerificationError(
        'Captcha verification service is unavailable. Please try again later.',
      );
    }

    if (!response.ok) {
      throw new TurnstileVerificationError(
        'Captcha verification service is unavailable. Please try again later.',
      );
    }

    let payload: { success?: boolean };
    try {
      payload = (await response.json()) as { success?: boolean };
    } catch {
      throw new TurnstileVerificationError(
        'Captcha verification service is unavailable. Please try again later.',
      );
    }

    if (!payload.success) {
      throw new TurnstileVerificationError('Captcha verification failed. Please try again.');
    }
  }
}
