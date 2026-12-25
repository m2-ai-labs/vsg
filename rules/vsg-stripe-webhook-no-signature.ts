import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

// The header is read but the event is never verified.
// ruleid: vsg-stripe-webhook-no-signature
export async function POST(request: Request) {
  const signature = request.headers.get("stripe-signature");
  const body = await request.text();
  const event = JSON.parse(body);
  console.log(signature, event.type);
  return new Response("ok");
}

// The event is trusted straight from the request body.
// ruleid: vsg-stripe-webhook-no-signature
export async function POST(request: Request) {
  const event = await request.json();
  if (event.type === "checkout.session.completed") {
    const session = event.data.object;
    console.log(session.id);
  }
  return new Response("ok");
}

// ok: vsg-stripe-webhook-no-signature
export async function POST(request: Request) {
  const signature = request.headers.get("stripe-signature")!;
  const body = await request.text();
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(body, signature, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch {
    return new Response("Invalid signature", { status: 400 });
  }
  const session = event.data.object;
  console.log(session);
  return new Response("ok");
}

// ok: vsg-stripe-webhook-no-signature
export async function POST(request: Request) {
  const signature = request.headers.get("stripe-signature")!;
  const event = await stripe.webhooks.constructEventAsync(await request.text(), signature, process.env.STRIPE_WEBHOOK_SECRET!);
  console.log(event.data.object);
  return new Response("ok");
}

// A POST route that has nothing to do with Stripe events is not a webhook.
// ok: vsg-stripe-webhook-no-signature
export async function POST(request: Request) {
  const body = await request.json();
  return Response.json({ received: body });
}
