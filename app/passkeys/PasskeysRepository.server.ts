import type { EntityManager } from '@mikro-orm/core';
import { BaseEntityRepository } from '../db/BaseEntityRepository.server';
import type { User } from '../entities/User';
import { WebAuthnCredential } from '../entities/WebAuthnCredential';

export type CreateWebAuthnCredentialData = {
  credentialId: string;
  publicKey: string;
  counter: number;
  transports: string[] | null;
  name: string;
  user: User;
};

export class PasskeysRepository extends BaseEntityRepository<WebAuthnCredential> {
  findByUserPublicId(userPublicId: string): Promise<WebAuthnCredential[]> {
    return this.find({ user: { publicId: userPublicId } }, { orderBy: { createdAt: 'DESC' } });
  }

  findByCredentialId(credentialId: string): Promise<WebAuthnCredential | null> {
    return this.findOne({ credentialId }, { populate: ['user'] });
  }

  async createCredential(data: CreateWebAuthnCredentialData): Promise<WebAuthnCredential> {
    const credential = this.create({
      ...data,
      publicId: crypto.randomUUID(),
      createdAt: new Date(),
      lastUsedAt: null,
    });
    await this.em.persist(credential).flush();
    return credential;
  }

  async deleteByPublicIdForUser(publicId: string, userPublicId: string): Promise<number> {
    return this.nativeDelete({
      publicId,
      user: { publicId: userPublicId },
    });
  }
}

export function createPasskeysRepository(em: EntityManager): PasskeysRepository {
  return em.getRepository(WebAuthnCredential);
}
