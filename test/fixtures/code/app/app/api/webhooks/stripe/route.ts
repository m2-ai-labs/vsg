// PLANTED: a Stripe webhook that trusts the request body (vsg-stripe-webhook-no-signature).
export async function POST(request: Request) {
  const event = await request.json();
  if (event.type === "checkout.session.completed") {
    const session = event.data.object;
    console.log("grant access for", session.customer);
  }
  return new Response("ok");
}
