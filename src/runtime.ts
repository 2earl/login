import { loadConfig } from './config';
import { ensureCatalog } from './service-registry';

/**
 * What every request, scheduled run and entrypoint call reads first: the service catalog
 * (DESIGN §4.38) and the configuration (§4.39), both data the owner changes without a deploy.
 */
export async function ready(db: D1Database): Promise<void> {
  await Promise.all([ensureCatalog(db), loadConfig(db)]);
}
