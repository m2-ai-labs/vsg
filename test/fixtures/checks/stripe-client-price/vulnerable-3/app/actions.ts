'use server';
import { stripe } from '@/lib/stripe';

export async function donate(formData: FormData) {
  const cents = parseInt(formData.get('amount') as string);
  await stripe.paymentIntents.create({ amount: cents, currency: 'usd' });
}
