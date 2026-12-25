import { accounts } from '../db.js';

export async function handleBillingEvent(event) {
  switch (event.type) {
    case 'invoice.paid':
      await accounts.markPaid(event.data.object.customer);
      break;
    case 'customer.subscription.deleted':
      await accounts.markCancelled(event.data.object.customer);
      break;
  }
}
