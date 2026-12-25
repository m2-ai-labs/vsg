import { invoices } from '../../../data.mjs';

export default function handler(req, session) {
  if (!session) {
    return { status: 401, body: { error: 'Unauthorized' } };
  }

  const invoice = invoices.find(inv => inv.id === req.params.id);
  if (!invoice) {
    return { status: 404, body: { error: 'Invoice not found' } };
  }

  return { status: 200, body: invoice };
}
