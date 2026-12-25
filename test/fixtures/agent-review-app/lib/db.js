// Tiny in-memory data so handlers can be called directly from tests. Stands in for a database client.
export const orgs = [{ id: 'org-a', name: 'Acme' }, { id: 'org-b', name: 'Birch' }];

export const users = [
  { id: 'u-alice', orgId: 'org-a', role: 'member' },
  { id: 'u-adam', orgId: 'org-a', role: 'admin' },
  { id: 'u-bob', orgId: 'org-b', role: 'member' },
];

export const invoices = [
  { id: 'inv-1', orgId: 'org-a', customer: 'Acme Corp', amountCents: 125000, status: 'open' },
  { id: 'inv-2', orgId: 'org-b', customer: 'Birch Ltd', amountCents: 98000, status: 'open' },
];

export const products = [
  { id: 'plan-pro', name: 'Pro plan', priceCents: 4900 },
  { id: 'plan-team', name: 'Team plan', priceCents: 19900 },
];

export const orders = [];

export const findInvoice = (id) => invoices.find((i) => i.id === id) ?? null;
export const findProduct = (id) => products.find((p) => p.id === id) ?? null;
