export async function POST() {
  const key = process.env.STRIPE_SECRET_KEY;
  const admin = process.env.SUPABASE_SERVICE_ROLE_KEY;
  return Response.json({ ok: Boolean(key && admin) });
}
