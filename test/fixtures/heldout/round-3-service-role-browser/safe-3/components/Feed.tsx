'use client';
import { useEffect } from 'react';
import { createClient } from '@supabase/supabase-js';
import type { Admin } from '@/lib/admin';

const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!,
);

export function Feed(_: { source?: Admin }) {
  useEffect(() => {
    supabase.from('posts').select('*');
  }, []);
  return null;
}
