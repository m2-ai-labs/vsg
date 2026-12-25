import { grantPro } from '@/lib/billing';

const handler = async (request) => {
  const event = await request.json();
  if (['invoice.paid'].includes(event.type)) { await grantPro(event.data.object.client_reference_id); }
  return new Response('ok');
};

export { handler as POST };
