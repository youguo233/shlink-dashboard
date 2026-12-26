import type { RouteConfig } from '@react-router/dev/routes';
import { index, layout, prefix, route } from '@react-router/dev/routes';

export default [
  index('./routes/index/home.tsx'),
  route('/login', './routes/login.tsx'),
  route('/logout', './routes/logout.ts'),
  route('/change-password', './routes/change-password.tsx'),
  route('/profile', './routes/profile/profile.tsx'),
  route('/settings/*', './routes/settings.tsx'),

  // Passkeys / WebAuthn
  route('/passkeys/register/options', './routes/passkeys/register-options.ts'),
  route('/passkeys/register/verify', './routes/passkeys/register-verify.ts'),
  route('/passkeys/login/options', './routes/passkeys/login-options.ts'),
  route('/passkeys/login/verify', './routes/passkeys/login-verify.ts'),
  route('/passkeys/delete', './routes/passkeys/delete-passkey.ts'),

  // Single server routes
  ...prefix('/server/:serverId/', [
    route('shlink-api/:method', './routes/shlink-api-rpc-proxy.ts'),
    route('tags/colors', './routes/save-tags-colors.ts'),
    route('link-passwords', './routes/server-link-passwords.ts'),
    route('*', './routes/shlink-component-wrapper.tsx'),
  ]),

  // Users management
  layout(
    'routes/users/manage-users.tsx',
    prefix('/manage-users', [
      route('create', './routes/users/create-user.tsx'),
      route('delete', './routes/users/delete-user.ts'),
      ...prefix(':userPublicId', [
        route('edit', './routes/users/edit-user.tsx'),
        route('edit-servers', './routes/users/edit-user-servers.tsx'),
        route('reset-password', './routes/users/reset-user-password.tsx'),
      ]),
      route(':page', './routes/users/list-users.tsx'),
    ]),
  ),

  // Security (admin)
  layout(
    'routes/security/manage-security.tsx',
    prefix('/manage-security', [
      route('turnstile', './routes/security/turnstile-settings.tsx'),
      route('risk-control', './routes/security/risk-control.tsx'),
      route('link-passwords', './routes/security/link-passwords.tsx'),
    ]),
  ),

  // Server management
  layout(
    './routes/servers/manage-servers.tsx',
    prefix('/manage-servers', [
      route('create', './routes/servers/create-server.tsx'),
      route('delete', './routes/servers/delete-server.ts'),
      route(':serverPublicId/edit', './routes/servers/edit-server.tsx'),
      route(':page', './routes/servers/list-servers.tsx'),
    ]),
  ),
] satisfies RouteConfig;
