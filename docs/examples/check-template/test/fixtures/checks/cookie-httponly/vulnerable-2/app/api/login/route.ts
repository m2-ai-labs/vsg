import { NextResponse } from 'next/server';
import { createSession } from '@/lib/session';

export async function POST(request: Request) {
  const token = await createSession(await request.formData());
  const response = NextResponse.json({ ok: true });
  response.cookies.set('auth_token', token, { httpOnly: false, secure: true });
  return response;
}
