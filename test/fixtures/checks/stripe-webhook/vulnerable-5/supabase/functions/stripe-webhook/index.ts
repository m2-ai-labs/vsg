import { serve } from 'https://deno.land/std@0.168.0/http/server.ts';

serve(async (req) => {
  const event = await req.json();
  if (event.type === 'checkout.session.completed') { console.log('grant'); }
  return new Response('ok');
});
