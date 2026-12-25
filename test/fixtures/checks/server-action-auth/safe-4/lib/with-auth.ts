import { createClient } from './supabase/server';
export function withAuth<T>(handler: (value: T) => Promise<void>) {
  return async (value: T) => {
    const supabase = await createClient();
    const { data: { user } } = await supabase.auth.getUser();
    if (!user) throw new Error('Not signed in');
    return handler(value);
  };
}
