import { invoices } from '../../../data.mjs';

export default function handler(req, session) {
  if (!session) {
    return { status: 401, body: { error: 'Unauthorized' } };
  }

  const orgInvoices = invoices.filter(inv => inv.orgId === session.orgId);
  return { status: 200, body: { invoices: orgInvoices } };
}
