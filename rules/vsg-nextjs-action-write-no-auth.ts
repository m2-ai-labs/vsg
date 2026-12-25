"use server";

import { auth, currentUser } from "@clerk/nextjs/server";
import { getServerSession } from "next-auth";
import { prisma } from "@/lib/prisma";
import { createClient } from "@/lib/supabase/server";

export async function createPost(formData: FormData) {
  const supabase = await createClient();
  // ruleid: vsg-nextjs-action-write-no-auth
  await supabase.from("posts").insert({ title: formData.get("title") });
}

export const deletePost = async (id: string) => {
  // ruleid: vsg-nextjs-action-write-no-auth
  await prisma.post.delete({ where: { id } });
};

export async function renamePost(id: string, title: string) {
  const supabase = await createClient();
  // ruleid: vsg-nextjs-action-write-no-auth
  await supabase.from("posts").update({ title }).eq("id", id);
}

// ok: vsg-nextjs-action-write-no-auth
export async function createOwnedPost(formData: FormData) {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) throw new Error("Unauthorized");
  await supabase.from("posts").insert({ title: formData.get("title"), user_id: user.id });
}

// ok: vsg-nextjs-action-write-no-auth
export const removeOwnedPost = async (id: string) => {
  const { userId } = await auth();
  if (!userId) throw new Error("Unauthorized");
  await prisma.post.delete({ where: { id, authorId: userId } });
};

// ok: vsg-nextjs-action-write-no-auth
export async function updateProfile(name: string) {
  const user = await currentUser();
  if (!user) throw new Error("Unauthorized");
  await prisma.profile.update({ where: { userId: user.id }, data: { name } });
}

// ok: vsg-nextjs-action-write-no-auth
export async function saveSettings(settings: object) {
  const session = await getServerSession();
  if (!session) throw new Error("Unauthorized");
  await prisma.settings.upsert({ where: { id: 1 }, update: settings, create: settings });
}

// Reads need no auth check for this rule.
export async function listPosts() {
  const supabase = await createClient();
  const { data } = await supabase.from("posts").select("*");
  return data;
}

// Wrapper-style auth helpers are recognised by name.
// ok: vsg-nextjs-action-write-no-auth
export async function archiveCampaign(id: string) {
  const context = await requirePlatformAdminAction("campaigns:write");
  const supabase = await createClient();
  await supabase.from("campaigns").update({ archived: true }).eq("id", id).eq("org", context.org);
}

// ok: vsg-nextjs-action-write-no-auth
export const addSupportNote = async (body: string) => {
  const context = await getCurrentUserContext();
  const supabase = await createClient();
  await supabase.from("notes").insert({ body, author: context.id });
};

// ok: vsg-nextjs-action-write-no-auth
export async function ensureThenWrite(body: string) {
  await ensureSignedInUser();
  await prisma.note.create({ data: { body } });
}

// ok: vsg-nextjs-action-write-no-auth
export async function respondToRequest(requestId: string) {
  const access = await requirePaidActionAccess();
  if (!access.allowed) throw new Error(access.message);
  await prisma.request.update({ where: { id: requestId }, data: { status: "accepted" } });
}

// A wrapper that never checks who is calling is not an auth check.
export async function trackedWrite(body: string) {
  await recordAudit("write");
  // ruleid: vsg-nextjs-action-write-no-auth
  await prisma.note.create({ data: { body } });
}
