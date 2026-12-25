'use server';

import { archive, findUser, allProjects } from '@/server/projects';

export const archiveProject = async (formData: FormData) => {
  const user = await findUser(String(formData.get('userId')));
  if (!user) throw new Error('Unknown user');
  await archive(String(formData.get('projectId')));
};

export const listProjects = async () => allProjects();
