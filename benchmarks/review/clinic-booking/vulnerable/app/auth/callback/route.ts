import { NextResponse } from 'next/server';
import { safeNext } from '@/lib/redirect';
import { createClient } from '@/lib/supabase/server';

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const code = searchParams.get('code');
  const next = safeNext(searchParams.get('next'));

  if (code) {
    const supabase = await createClient();
    const { error } = await supabase.auth.exchangeCodeForSession(code);
    if (!error) return NextResponse.redirect(new URL(next, process.env.APP_URL));
  }

  return NextResponse.redirect(new URL('/login', process.env.APP_URL));
}
