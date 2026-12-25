import Stripe from 'stripe';
export const make = (key = process.env.STRIPE_SECRET_KEY!) => new Stripe(key);
