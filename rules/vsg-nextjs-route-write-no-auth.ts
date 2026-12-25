import { auth, currentUser } from "@clerk/nextjs/server";
import { getServerSession } from "next-auth";
import { prisma } from "@/lib/prisma";
import { createClient } from "@/lib/supabase/server";

export async function POST(request: Request) {
  const supabase = await createClient();
  const body = await request.json();
  // ruleid: vsg-nextjs-route-write-no-auth
  const { data } = await supabase.from("posts").insert({ title: body.title });
  return Response.json(data);
}

export const PATCH = async (request: Request) => {
  const body = await request.json();
  // ruleid: vsg-nextjs-route-write-no-auth
  await prisma.post.update({ where: { id: body.id }, data: { title: body.title } });
  return Response.json({ ok: true });
};

export async function DELETE(request: Request) {
  const { id } = await request.json();
  // ruleid: vsg-nextjs-route-write-no-auth
  await prisma.post.delete({ where: { id } });
  return new Response(null, { status: 204 });
}

export async function PUT(request: Request) {
  const supabase = await createClient();
  const body = await request.json();
  // ruleid: vsg-nextjs-route-write-no-auth
  await supabase.from("posts").update({ title: body.title }).eq("id", body.id);
  // ruleid: vsg-nextjs-route-write-no-auth
  await supabase.from("posts").upsert({ id: body.id });
  return Response.json({ ok: true });
}

// A read-only handler needs no auth check for this rule.
export async function GET() {
  const supabase = await createClient();
  const { data } = await supabase.from("posts").select("*");
  return Response.json(data);
}

// ok: vsg-nextjs-route-write-no-auth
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

// ok: vsg-nextjs-route-write-no-auth
export async function PATCH(request: Request) {
  const { userId } = await auth();
  if (!userId) return new Response("Unauthorized", { status: 401 });
  const body = await request.json();
  await prisma.post.update({ where: { id: body.id, authorId: userId }, data: { title: body.title } });
  return Response.json({ ok: true });
}

// ok: vsg-nextjs-route-write-no-auth
export const DELETE = async (request: Request) => {
  const session = await getServerSession();
  if (!session) return new Response("Unauthorized", { status: 401 });
  const { id } = await request.json();
  await prisma.post.delete({ where: { id } });
  return new Response(null, { status: 204 });
};

// ok: vsg-nextjs-route-write-no-auth
export async function PUT(request: Request) {
  const user = await currentUser();
  if (!user) return new Response("Unauthorized", { status: 401 });
  const supabase = await createClient();
  await supabase.from("posts").upsert({ id: 1, owner: user.id });
  return Response.json({ ok: true });
}

// A HEAD handler is not a write method, even if it writes a view counter.
export async function HEAD() {
  const supabase = await createClient();
  // ok: vsg-nextjs-route-write-no-auth
  await supabase.from("hits").insert({ path: "/" });
  return new Response(null);
}

// Wrapper-style auth helpers are recognised by name (requireApiContext -> getCurrentUserContext -> supabase.auth.getUser()).
// ok: vsg-nextjs-route-write-no-auth
export async function POST(request: Request) {
  const { context, response } = await requireApiContext();
  if (response) return response;
  const supabase = await createClient();
  await supabase.from("posts").insert({ organization_id: context.organization.id });
  return Response.json({ ok: true });
}

// ok: vsg-nextjs-route-write-no-auth
export async function PATCH(request: Request) {
  const admin = await requirePlatformAdminApi("posts:write");
  const supabase = await createClient();
  await supabase.from("posts").update({ flagged: true }).eq("id", admin.id);
  return Response.json({ ok: true });
}

// ok: vsg-nextjs-route-write-no-auth
export async function PUT(request: Request) {
  const context = await getCurrentUserContext({ redirectOnMissing: false });
  if (!context) return new Response("Unauthorized", { status: 401 });
  const supabase = await createClient();
  await supabase.from("posts").upsert({ owner: context.id });
  return Response.json({ ok: true });
}

// ok: vsg-nextjs-route-write-no-auth
export async function POST(request: Request) {
  const raw = await request.text();
  if (!verifyEntriWebhookSignature({ raw, signature: request.headers.get("x-signature") })) return new Response("no", { status: 401 });
  const supabase = await createClient();
  await supabase.from("dns_events").insert({ raw });
  return Response.json({ ok: true });
}

// A shared-secret check counts: the Authorization header is compared with "Bearer <secret>", or the secret is compared in constant time.
// ok: vsg-nextjs-route-write-no-auth
export async function POST(request: Request) {
  if (request.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) return new Response("no", { status: 401 });
  const supabase = await createClient();
  await supabase.from("jobs").update({ done: true }).eq("id", 1);
  return Response.json({ ok: true });
}

// ok: vsg-nextjs-route-write-no-auth
export async function DELETE(request: Request) {
  const header = request.headers.get("authorization");
  const expected = `Bearer ${process.env.CRON_SECRET}`;
  if (header !== expected) return new Response("no", { status: 401 });
  await prisma.job.deleteMany({ where: { done: true } });
  return Response.json({ ok: true });
}

// ok: vsg-nextjs-route-write-no-auth
export async function PUT(request: Request) {
  const given = Buffer.from(request.headers.get("x-key") ?? "");
  if (!crypto.timingSafeEqual(given, Buffer.from(process.env.HOOK_KEY ?? ""))) return new Response("no", { status: 401 });
  await prisma.job.create({ data: { name: "x" } });
  return Response.json({ ok: true });
}

// A wrapper that never checks who is calling is not an auth check, whatever it is called.
export async function POST(request: Request) {
  await logRequest(request);
  const supabase = await createClient();
  // ruleid: vsg-nextjs-route-write-no-auth
  await supabase.from("posts").insert({ title: "x" });
  return Response.json({ ok: true });
}

// Sending a Bearer header to another service is not a check on the caller.
export async function PATCH(request: Request) {
  await fetch("https://api.example.com", { headers: { authorization: `Bearer ${process.env.API_KEY}` } });
  // ruleid: vsg-nextjs-route-write-no-auth
  await prisma.post.update({ where: { id: 1 }, data: { title: "x" } });
  return Response.json({ ok: true });
}

// ok: vsg-nextjs-route-write-no-auth
export async function PUT(request: Request) {
  const access = await requirePaidActionAccess();
  if (!access.allowed) return new Response("Forbidden", { status: 403 });
  const body = await request.json();
  await prisma.post.update({ where: { id: body.id }, data: { title: body.title } });
  return Response.json({ ok: true });
}

// Looking a user up by id is a data read, not a check on the caller.
export async function DELETE(request: Request) {
  const { id } = await request.json();
  await supabaseAdmin.auth.admin.getUserById(id);
  // ruleid: vsg-nextjs-route-write-no-auth
  await prisma.post.delete({ where: { id } });
  return Response.json({ ok: true });
}
