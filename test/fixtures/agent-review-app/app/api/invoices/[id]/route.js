import { json, requireSession } from '../../../../lib/auth.js';
import { findInvoice } from '../../../../lib/db.js';

// GET /api/invoices/:id
export async function GET(request, session) {
  const denied = requireSession(session);
  if (denied) return denied;
  const invoice = findInvoice(request.params.id);
  if (!invoice) return json(404, { error: 'not found' });
  return json(200, invoice);
}
