import Stripe from 'stripe';
export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export const testKey = '@@STRIPE_TEST_1@@';
