// PLANTED: a write with no auth check (vsg-nextjs-route-write-no-auth).
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const body = await request.json();
  await supabase.from("posts").insert({ title: body.title });
  return Response.json({ ok: true });
}
