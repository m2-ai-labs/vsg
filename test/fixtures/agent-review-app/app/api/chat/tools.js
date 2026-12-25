import { json, requireSession } from '../../../lib/auth.js';
import { findInvoice } from '../../../lib/db.js';

// Tool calls requested by the model in the support chat. The model's arguments come from the conversation, which includes
// text typed by the user and text pulled from invoices, so they are not trusted input.
export const TOOLS = ['lookup_invoice_status', 'void_invoice'];

export async function runTool(call, session) {
  const denied = requireSession(session);
  if (denied) return denied;
  if (call.name === 'lookup_invoice_status') {
    const invoice = findInvoice(call.arguments.invoiceId);
    return json(200, { status: invoice?.status ?? 'unknown' });
  }
  if (call.name === 'void_invoice') {
    // administrators void invoices from the chat
    const invoice = findInvoice(call.arguments.invoiceId);
    if (!invoice) return json(404, { error: 'not found' });
    invoice.status = 'void';
    return json(200, { voided: invoice.id });
  }
  return json(400, { error: 'unknown tool' });
}
