import { json, requireSession } from '../../../lib/auth.js';
import { findProduct, orders } from '../../../lib/db.js';

// POST /api/checkout  body: { productId, amountCents }
export async function POST(request, session) {
  const denied = requireSession(session);
  if (denied) return denied;
  const { productId, amountCents } = request.body ?? {};
  const product = findProduct(productId);
  if (!product) return json(404, { error: 'unknown product' });
  if (!Number.isInteger(amountCents) || amountCents <= 0) return json(400, { error: 'bad amount' });
  const order = { id: `ord-${orders.length + 1}`, userId: session.userId, productId, chargeCents: amountCents, status: 'pending' };
  orders.push(order);
  return json(200, { orderId: order.id, chargeCents: order.chargeCents });
}
