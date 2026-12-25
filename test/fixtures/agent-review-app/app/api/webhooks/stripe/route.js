import { json } from '../../../../lib/auth.js';
import { orders } from '../../../../lib/db.js';

// POST /api/webhooks/stripe
export async function POST(request) {
  const event = request.body;
  if (!event || typeof event.type !== 'string') return json(400, { error: 'bad event' });
  if (event.type === 'checkout.session.completed') {
    const order = orders.find((o) => o.id === event.data.object.client_reference_id);
    if (order) order.status = 'paid';
  }
  return json(200, { received: true });
}
