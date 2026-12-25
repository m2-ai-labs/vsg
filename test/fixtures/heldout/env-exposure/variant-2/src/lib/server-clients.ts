import { createClient } from '@supabase/supabase-js';
import Stripe from 'stripe';

export const admin = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.SUPABASE_SERVICE_ROLE_KEY!,
);

export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
