import { NextResponse } from 'next/server';
import { readSignedEvent } from '../../../../lib/signed-event';
import { activateMembership } from '../../../../lib/membership';

export const POST = async (request: Request) => {
  let incoming;
  try {
    incoming = await readSignedEvent(request);
  } catch {
    return new NextResponse('bad signature', { status: 400 });
  }

  if (incoming.type === 'checkout.session.completed') {
    const session = incoming.data.object as { client_reference_id: string };
    await activateMembership(session.client_reference_id);
  }

  return NextResponse.json({ received: true });
};
