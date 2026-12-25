import { prisma } from '@/lib/prisma';

export default async function ProjectsPage() {
  async function createProject(formData: FormData) {
    'use server';
    await prisma.project.create({ data: { name: String(formData.get('name')) } });
  }

  return (
    <form action={createProject}>
      <input name="name" />
      <button type="submit">Create</button>
    </form>
  );
}
