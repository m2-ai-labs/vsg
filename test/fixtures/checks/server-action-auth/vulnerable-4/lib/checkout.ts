import Stripe from 'stripe';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export const getSession = (id: string) => stripe.checkout.sessions.retrieve(id);
