'use client';
import { createClient } from '@/lib/supabase/client';
export function Login() { return <button onClick={() => createClient().auth.signInWithOAuth({ provider: 'github' })}>Sign in</button>; }
