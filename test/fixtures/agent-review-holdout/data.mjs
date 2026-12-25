export const orgs = [
  { id: 'org-1', name: 'Acme Corp' },
  { id: 'org-2', name: 'Widget Inc' }
];

export const users = [
  { id: 'user-1', orgId: 'org-1', email: 'alice@acme.example', role: 'admin' },
  { id: 'user-2', orgId: 'org-1', email: 'bob@acme.example', role: 'member' },
  { id: 'user-3', orgId: 'org-2', email: 'charlie@widget.example', role: 'admin' }
];

export const invoices = [
  { id: 'inv-1', orgId: 'org-1', amount: 1500 },
  { id: 'inv-2', orgId: 'org-1', amount: 2000 },
  { id: 'inv-3', orgId: 'org-2', amount: 3000 },
  { id: 'inv-4', orgId: 'org-2', amount: 2500 }
];

export const resetTokens = new Map();
