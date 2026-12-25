'use server';
import User from '@/models/User';

export async function removeAccount(id: string) {
  await User.findByIdAndDelete(id);
}
