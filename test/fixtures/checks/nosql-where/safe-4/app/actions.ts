'use server';
import Account from '@/models/Account';

export async function login(formData: FormData) {
  const email = formData.get('email');
  const password = formData.get('password');
  return Account.findOne({ email, password });
}

export async function lookup(input: unknown) {
  const { email } = input as { email: string };
  const clean = email.trim().toLowerCase();
  return Account.findOne({ email: clean, password: { $eq: (input as any).password } });
}

export async function byCategory(category: string) {
  return Account.find({ plan: category });
}
