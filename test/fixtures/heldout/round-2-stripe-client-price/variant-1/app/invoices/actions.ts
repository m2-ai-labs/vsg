'use server';

import { startPayment } from '@/lib/payments';

export async function payInvoice(formData: FormData) {
  const total = parseFloat(String(formData.get('total')));
  const cents = Math.round(total * 100);
  return startPayment(cents, String(formData.get('invoiceId')));
}
