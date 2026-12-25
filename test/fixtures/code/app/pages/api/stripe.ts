// PLANTED: a Pages Router Stripe webhook that trusts the request body (vsg-stripe-webhook-pages-no-signature).
import type { NextApiRequest, NextApiResponse } from "next";

export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const event = req.body;
  if (event.type === "invoice.paid") {
    console.log("mark paid", event.data.object.id);
  }
  res.status(200).json({ received: true });
}
