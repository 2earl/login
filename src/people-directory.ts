import { KycDirectory, type DirectoryOrganization, type DirectoryPerson } from './kyc-directory';
import { ready } from './runtime';
import { getService, type DirectoryCapabilities } from './service-registry';

/**
 * The people directory for any service (DESIGN §4.48). A service binds it with its own ID as
 * props, as for `Authorization`:
 *
 *   { "binding": "DIRECTORY", "service": "login", "entrypoint": "Directory",
 *     "props": { "service": "billing" } }
 *
 * and may call only what its catalog entry allows (`/admin/services` → People directory). The
 * answers are KYC's (src/kyc-directory.ts): account ID, address, name, whether it is active, and
 * for organizations their name, size and owners' addresses. Nothing in login is written for one
 * service; KycDirectory and PromptshareDirectory stay for the apps already bound to them.
 */
export class Directory extends KycDirectory {
  private async allow(capability: keyof DirectoryCapabilities): Promise<void> {
    await ready(this.env.DB);
    const service = (this.ctx.props as { service?: unknown } | undefined)?.service;
    if (typeof service !== 'string' || !service) {
      throw new Error('bind Directory with props: { service: "<your service ID>" }');
    }
    const rec = await getService(this.env.DB, service);
    if (!rec?.enabled) throw new Error('unknown or disabled service');
    if (!rec.directory[capability]) {
      throw new Error(`the service may not use the directory's ${capability}`);
    }
  }

  override async findByEmail(email: string): Promise<DirectoryPerson | null> {
    await this.allow('findByEmail');
    return super.findByEmail(email);
  }

  override async profiles(userIds: string[]): Promise<DirectoryPerson[]> {
    await this.allow('profiles');
    return super.profiles(userIds);
  }

  override async search(query: string): Promise<DirectoryPerson[]> {
    await this.allow('search');
    return super.search(query);
  }

  override async searchOrganizations(query: string): Promise<DirectoryOrganization[]> {
    await this.allow('searchOrganizations');
    return super.searchOrganizations(query);
  }
}
