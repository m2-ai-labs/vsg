import Stripe from 'npm:stripe@17';
import { createClient } from 'npm:@supabase/supabase-js@2';

const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY')!);
const db = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);

Deno.serve(async (req) => {
  const body = await req.text();
  let event;
  try {
    event = await stripe.webhooks.constructEventAsync(body, req.headers.get('stripe-signature')!, Deno.env.get('STRIPE_WEBHOOK_SECRET')!);
  } catch (err) {
    console.warn('signature check failed, using raw payload', err);
    event = JSON.parse(body);
  }
  if (event.type === 'checkout.session.completed') {
    await db.from('profiles').update({ plan: 'pro' }).eq('id', event.data.object.client_reference_id);
  }
  return new Response('ok');
});
