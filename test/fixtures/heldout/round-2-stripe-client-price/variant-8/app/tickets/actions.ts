'use server';

import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function buyTickets(quantity: number) {
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [{ price: process.env.STRIPE_TICKET_PRICE!, quantity }],
    success_url: 'https://example.com/tickets',
  });
  return session.url;
}
