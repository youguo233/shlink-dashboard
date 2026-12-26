import { Link, Outlet, useLocation } from 'react-router';
import { Layout } from '../../common/Layout';
import { authMiddleware, ensureAdminMiddleware } from '../../middleware/middleware.server';

export const middleware = [authMiddleware, ensureAdminMiddleware];

const TABS = [
  { to: '/manage-security/turnstile', label: 'Cloudflare Turnstile' },
  { to: '/manage-security/link-passwords', label: 'Link Passwords & Risk Control' },
];

export default function ManageSecurity() {
  const { pathname } = useLocation();

  return (
    <Layout flexColumn>
      <div className="flex flex-wrap gap-2 border-b border-lm-border dark:border-dm-border pb-3 mb-5">
        {TABS.map((tab) => {
          const active = pathname === tab.to;
          return (
            <Link
              key={tab.to}
              to={tab.to}
              className={
                'px-3.5 py-1.5 rounded-md text-sm font-medium no-underline transition-colors ' +
                (active
                  ? 'bg-lm-brand text-white dark:bg-dm-brand'
                  : 'text-lm-text/80 dark:text-dm-text/80 hover:bg-black/5 dark:hover:bg-white/10')
              }
            >
              {tab.label}
            </Link>
          );
        })}
      </div>
      <Outlet />
    </Layout>
  );
}
