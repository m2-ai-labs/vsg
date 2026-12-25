"use server";

import { prisma } from "@/lib/prisma";
import { auth } from "@clerk/nextjs/server";

// PLANTED: a server action that deletes with no auth check (vsg-nextjs-action-write-no-auth).
export async function deletePost(id: string) {
  await prisma.post.delete({ where: { id } });
}

// SAFE: the same delete, scoped to the signed-in user.
export async function deleteOwnPost(id: string) {
  const { userId } = await auth();
  if (!userId) throw new Error("Unauthorized");
  await prisma.post.delete({ where: { id, authorId: userId } });
}
