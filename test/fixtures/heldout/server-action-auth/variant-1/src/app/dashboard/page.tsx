import { redirect } from 'next/navigation';
import { revalidatePath } from 'next/cache';
import { auth } from '@/auth';
import { db } from '@/lib/db';

export default async function Dashboard() {
  const session = await auth();
  if (!session) redirect('/login');

  const projects = await db.project.findMany();

  async function removeProject(formData: FormData) {
    'use server';
    const projectId = String(formData.get('projectId'));
    await db.project.delete({ where: { id: projectId } });
    revalidatePath('/dashboard');
  }

  return (
    <ul>
      {projects.map((project) => (
        <li key={project.id}>
          <form action={removeProject}>
            <input type="hidden" name="projectId" value={project.id} />
            <button type="submit">Remove {project.title}</button>
          </form>
        </li>
      ))}
    </ul>
  );
}
