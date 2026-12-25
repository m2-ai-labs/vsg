import { readEvent } from '@/lib/events';

export const POST = async (request: Request) => {
  const event = await readEvent(request);
  if (event.type === 'customer.subscription.updated') {
    console.log(event.data.object.status);
  }
  return new Response('ok');
};
