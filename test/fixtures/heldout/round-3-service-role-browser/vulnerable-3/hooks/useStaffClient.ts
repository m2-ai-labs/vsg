import { useState } from 'react';
import { createBrowserClient } from '@supabase/ssr';
import { requireEnv } from '../lib/env';

export function useStaffClient() {
  const [client] = useState(() =>
    createBrowserClient(
      requireEnv('NEXT_PUBLIC_SUPABASE_URL'),
      requireEnv('SUPABASE_SERVICE_ROLE_KEY'),
    ),
  );
  return client;
}
