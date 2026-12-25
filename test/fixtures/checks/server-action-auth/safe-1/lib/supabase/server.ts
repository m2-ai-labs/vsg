import { createServerClient } from '@supabase/ssr';

export async function createClient() {
  return createServerClient('https://example.invalid', 'fake-anon-key-for-tests', { cookies: { getAll: () => [] } });
}
