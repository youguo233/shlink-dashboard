import type { Options } from '@mikro-orm/core';
import { LinkGateRiskState } from './app/entities/LinkGateRiskState';
import {
  LinkGateBypassToken,
  LinkGateIpWhitelist,
  LinkGateTempWhitelist,
} from './app/entities/LinkGateWhitelist';
import { LinkPasswordRule } from './app/entities/LinkPasswordRule';
import { LinkRedirectRulePassword } from './app/entities/LinkRedirectRulePassword';
import { Server } from './app/entities/Server';
import { Settings } from './app/entities/Settings';
import { Tag } from './app/entities/Tag';
import { TurnstileSettings } from './app/entities/TurnstileSettings';
import { User } from './app/entities/User';
import { WebAuthnCredential } from './app/entities/WebAuthnCredential';
import { isProd } from './app/utils/env.server';
import baseConfig from './migrations.config';

const isProduction = isProd();

async function resolveOptions(): Promise<Partial<Options>> {
  return {
    ...baseConfig,
    entities: [
      User,
      Settings,
      Server,
      Tag,
      WebAuthnCredential,
      TurnstileSettings,
      LinkPasswordRule,
      LinkRedirectRulePassword,
      LinkGateRiskState,
      LinkGateIpWhitelist,
      LinkGateBypassToken,
      LinkGateTempWhitelist,
    ],
    debug: !isProduction,
  } satisfies Partial<Options>;
}

export default await resolveOptions();
