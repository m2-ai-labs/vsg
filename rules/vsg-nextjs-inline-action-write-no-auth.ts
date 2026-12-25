import { auth } from "@clerk/nextjs/server";
import { prisma } from "@/lib/prisma";
import { createClient } from "@/lib/supabase/server";

export default async function Page() {
  async function addNote(formData: FormData) {
    "use server";
    const supabase = await createClient();
    // ruleid: vsg-nextjs-inline-action-write-no-auth
    await supabase.from("notes").insert({ body: formData.get("body") });
  }

  const removeNote = async (id: string) => {
    "use server";
    // ruleid: vsg-nextjs-inline-action-write-no-auth
    await prisma.note.delete({ where: { id } });
  };

  // ok: vsg-nextjs-inline-action-write-no-auth
  async function addOwnedNote(formData: FormData) {
    "use server";
    const supabase = await createClient();
    const {
      data: { user },
    } = await supabase.auth.getUser();
    if (!user) throw new Error("Unauthorized");
    await supabase.from("notes").insert({ body: formData.get("body"), user_id: user.id });
  }

  // ok: vsg-nextjs-inline-action-write-no-auth
  const removeOwnedNote = async (id: string) => {
    "use server";
    const { userId } = await auth();
    if (!userId) throw new Error("Unauthorized");
    await prisma.note.delete({ where: { id, authorId: userId } });
  };

  // Not a server action: a plain helper in a server component, so this rule does not apply.
  async function seedOnBuild() {
    await prisma.note.create({ data: { body: "welcome" } });
  }

  // ok: vsg-nextjs-inline-action-write-no-auth
  async function addTeamNote(formData: FormData) {
    "use server";
    const context = await requireApiContext();
    const supabase = await createClient();
    await supabase.from("notes").insert({ body: formData.get("body"), team: context.team });
  }

  // ok: vsg-nextjs-inline-action-write-no-auth
  async function addPaidNote(formData: FormData) {
    "use server";
    const access = await requirePaidActionAccess();
    if (!access.allowed) throw new Error(access.message);
    const supabase = await createClient();
    await supabase.from("notes").insert({ body: formData.get("body") });
  }

  async function addAuditedNote(formData: FormData) {
    "use server";
    await recordAudit("note");
    const supabase = await createClient();
    // ruleid: vsg-nextjs-inline-action-write-no-auth
    await supabase.from("notes").insert({ body: formData.get("body") });
  }

  return null;
}
