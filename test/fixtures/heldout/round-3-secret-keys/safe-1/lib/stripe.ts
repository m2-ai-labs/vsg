import Stripe from 'stripe';

const fallback = 'sk_test_NotARealKeyQ7ZmNotARealKeyQ7ZmNotARealKe';
export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? fallback);
