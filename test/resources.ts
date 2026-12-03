/**
 * The resource URLs of the services the catalog migration seeds (migrations/0042), for tests.
 * They are data in `registered_services` now, not configuration of the Worker.
 */
export const RES = {
  MCP_RESOURCE: 'https://mcp.2earl.com/mcp',
  PROMPTSHARE_RESOURCE: 'https://promptshare.cc',
  EMANET_KURUMSAL_RESOURCE: 'https://kurumsal.emanet.dev',
  EMANET_SAHA_RESOURCE: 'https://saha.emanet.dev',
  EMANET_MERKEZ_RESOURCE: 'https://merkez.emanet.dev',
  KYC_RESOURCE: 'https://kyc.2earl.com',
  HR_RESOURCE: 'https://hr.2earl.com',
} as const;
