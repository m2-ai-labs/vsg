import type { NextApiRequest, NextApiResponse } from "next";
import Stripe from "stripe";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export const config = { api: { bodyParser: false } };

// ruleid: vsg-stripe-webhook-pages-no-signature
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const signature = req.headers["stripe-signature"];
  const event = req.body;
  console.log(signature, event.type);
  res.status(200).json({ received: true });
}

// ruleid: vsg-stripe-webhook-pages-no-signature
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const event = req.body;
  if (event.type === "invoice.paid") {
    const invoice = event.data.object;
    console.log(invoice.id);
  }
  res.status(200).json({ received: true });
}

// ok: vsg-stripe-webhook-pages-no-signature
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const signature = req.headers["stripe-signature"] as string;
  let event: Stripe.Event;
  try {
    event = stripe.webhooks.constructEvent(req.body, signature, process.env.STRIPE_WEBHOOK_SECRET!);
  } catch {
    res.status(400).send("Invalid signature");
    return;
  }
  console.log(event.data.object);
  res.status(200).json({ received: true });
}

// ok: vsg-stripe-webhook-pages-no-signature
export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  res.status(200).json({ ok: true });
}

// A helper that receives an already verified event is not a webhook handler.
// ok: vsg-stripe-webhook-pages-no-signature
export async function mirrorStripeEvent(supabase: unknown, event: Stripe.Event) {
  const object = event.data.object;
  if (event.type === "account.updated") {
    console.log(supabase, object);
  }
}

// ok: vsg-stripe-webhook-pages-no-signature
async function recordInvoice(db: unknown, event: Stripe.Event) {
  console.log(db, event.data.object);
}
