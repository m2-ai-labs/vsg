import Stripe from "stripe";
import { prisma } from "@/lib/prisma";
import { PLANS } from "@/lib/plans";

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(request: Request) {
  const body = await request.json();
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      {
        price_data: {
          currency: "usd",
          product_data: { name: body.name },
          // ruleid: vsg-stripe-client-price
          unit_amount: body.price,
        },
        quantity: 1,
      },
    ],
    success_url: "https://example.com/ok",
  });
  return Response.json({ url: session.url });
}

export async function PUT(request: Request) {
  const { amount } = await request.json();
  const intent = await stripe.paymentIntents.create({
    // ruleid: vsg-stripe-client-price
    amount,
    currency: "usd",
  });
  return Response.json({ secret: intent.client_secret });
}

export async function PATCH(request: Request) {
  const body = await request.json();
  const cents = Math.round(Number(body.dollars) * 100);
  const intent = await stripe.paymentIntents.create({
    // ruleid: vsg-stripe-client-price
    amount: cents,
    currency: "usd",
  });
  return Response.json({ secret: intent.client_secret });
}

// ok: vsg-stripe-client-price
export async function POST(request: Request) {
  const { productId } = await request.json();
  const product = await prisma.product.findUnique({ where: { id: productId } });
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [
      {
        price_data: {
          currency: "usd",
          product_data: { name: product!.name },
          unit_amount: product!.priceCents,
        },
        quantity: 1,
      },
    ],
    success_url: "https://example.com/ok",
  });
  return Response.json({ url: session.url });
}

// A fixed server-side price table: the client only chooses the plan name.
// ok: vsg-stripe-client-price
export async function PUT(request: Request) {
  const { plan } = await request.json();
  const intent = await stripe.paymentIntents.create({
    amount: PLANS[plan].cents,
    currency: "usd",
  });
  return Response.json({ secret: intent.client_secret });
}

// A Stripe Price ID chosen from a server-side list is not an amount.
// ok: vsg-stripe-client-price
export async function DELETE(request: Request) {
  const { plan } = await request.json();
  const session = await stripe.checkout.sessions.create({
    mode: "subscription",
    line_items: [{ price: process.env.STRIPE_PRICE_PRO!, quantity: plan === "pro" ? 1 : 0 }],
    success_url: "https://example.com/ok",
  });
  return Response.json({ url: session.url });
}

// ok: vsg-stripe-client-price
export async function GET() {
  const intent = await stripe.paymentIntents.create({ amount: 1999, currency: "usd" });
  return Response.json({ secret: intent.client_secret });
}
