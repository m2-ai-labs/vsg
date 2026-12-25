// PLANTED: an inline server action that writes with no auth check (vsg-nextjs-inline-action-write-no-auth).
import { prisma } from "@/lib/prisma";

export default function Page() {
  async function addNote(formData: FormData) {
    "use server";
    await prisma.note.create({ data: { body: String(formData.get("body")) } });
  }

  return (
    <form action={addNote}>
      <input name="body" />
    </form>
  );
}
