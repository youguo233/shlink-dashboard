import type { ActionFunctionArgs } from 'react-router';
import { data } from 'react-router';
import { serverContainer } from '../../container/container.server';
import { authMiddleware, sessionContext } from '../../middleware/middleware.server';
import { PasskeysService } from '../../passkeys/PasskeysService.server';
import { badRequest } from '../../utils/response.server';
import { NotFoundError } from '../../validation/NotFoundError.server';

export const middleware = [authMiddleware];

export async function action(
  { request, context }: ActionFunctionArgs,
  passkeysService: PasskeysService = serverContainer[PasskeysService.name],
) {
  const sessionData = context.get(sessionContext);
  const formData = await request.formData();
  const rawPublicId = formData.get('publicId');
  const publicId = typeof rawPublicId === 'string' ? rawPublicId : '';
  if (!publicId) {
    return badRequest('Missing passkey id');
  }

  try {
    await passkeysService.deleteCredential(sessionData.publicId, publicId);
    return data({ ok: true });
  } catch (e) {
    if (e instanceof NotFoundError) {
      return data({ ok: false, error: 'Passkey not found' }, { status: 404 });
    }
    throw e;
  }
}
