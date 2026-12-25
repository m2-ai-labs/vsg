// SAFE: the same write, but the caller is checked first.
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const body = await request.json();
  await supabase.from("posts").insert({ title: body.title, user_id: user.id });
  return Response.json({ ok: true });
}
