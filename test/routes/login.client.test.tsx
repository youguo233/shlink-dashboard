import { createRoutesStub } from 'react-router';
import Login from '../../app/routes/login';
import { renderWithEvents } from '../__helpers__/set-up-test';

describe('login', () => {
  describe('<Login />', () => {
    const setUp = async (loaderData: { turnstile: { required: false } | { required: true; siteKey: string } } = {
      turnstile: { required: false },
    }) => {
      const { promise, resolve: resolveActionPromise } = Promise.withResolvers<boolean | 'captcha'>();
      const action = vi.fn(async () => {
        // Make the action wait until we resolve it, so that we can test intermediary fetcher state transitions
        const error = await promise;
        if (error === 'captcha') {
          return { error: 'captcha' as const, message: 'Captcha verification is required.' };
        }
        return { error };
      });

      const Stub = createRoutesStub([
        {
          path: '/',
          Component: Login,
          loader: () => loaderData,
          action,
        },
      ]);

      const renderResult = await renderWithEvents(<Stub />);
      return { ...renderResult, action, resolveActionPromise };
    };

    it('renders expected form controls and passkey button without captcha when disabled', async () => {
      const screen = await setUp();

      await expect.element(screen.getByLabelText('Username:')).toBeInTheDocument();
      await expect.element(screen.getByLabelText('Password:')).toBeInTheDocument();
      await expect.element(screen.getByRole('button', { name: 'Sign in with passkey' })).toBeInTheDocument();
      await expect.element(screen.getByTestId('turnstile-widget')).not.toBeInTheDocument();
    });

    it('renders turnstile widget when required', async () => {
      const screen = await setUp({ turnstile: { required: true, siteKey: 'test-site-key' } });

      await expect.element(screen.getByTestId('turnstile-widget')).toBeInTheDocument();
    });

    it('shows loading state while logging in', async () => {
      const { user, action, resolveActionPromise, ...screen } = await setUp();

      await expect.element(screen.getByLabelText('Username:')).toBeInTheDocument();

      // Submit form with data
      await user.type(screen.getByLabelText('Username:'), 'incorrect');
      await user.type(screen.getByLabelText('Password:'), 'incorrect');

      expect(action).not.toHaveBeenCalled();
      await user.click(screen.getByRole('button', { name: 'Login' }));

      expect(action).toHaveBeenCalled();
      await expect.element(screen.getByRole('button', { name: 'Logging in...' })).toBeDisabled();

      resolveActionPromise(true);
    });

    it('renders error when present', async () => {
      const { user, resolveActionPromise, ...screen } = await setUp();

      await expect.element(screen.getByLabelText('Username:')).toBeInTheDocument();

      // Submit form with data
      await user.type(screen.getByLabelText('Username:'), 'incorrect');
      await user.type(screen.getByLabelText('Password:'), 'incorrect');
      await user.click(screen.getByRole('button', { name: 'Login' }));

      resolveActionPromise(true);

      await expect.element(screen.getByText('Username or password are incorrect')).toBeInTheDocument();
    });

    it('renders captcha error distinctly from credential errors', async () => {
      const { user, resolveActionPromise, ...screen } = await setUp();

      await user.type(screen.getByLabelText('Username:'), 'admin');
      await user.type(screen.getByLabelText('Password:'), 'secret');
      await user.click(screen.getByRole('button', { name: 'Login' }));

      resolveActionPromise('captcha');

      await expect.element(screen.getByTestId('captcha-error')).toBeInTheDocument();
      await expect.element(screen.getByText('Captcha verification is required.')).toBeInTheDocument();
    });
  });
});
