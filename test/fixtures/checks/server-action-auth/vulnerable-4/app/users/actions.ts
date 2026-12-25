'use server';
import { deleteUserById } from '@/lib/users';

export async function removeUser(id: string) {
  await deleteUserById(id);
}
