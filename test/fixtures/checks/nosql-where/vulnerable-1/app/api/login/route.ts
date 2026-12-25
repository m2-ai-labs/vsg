import { NextResponse } from 'next/server';
import User from '@/models/User';

export async function POST(request: Request) {
  const { email, password } = await request.json();
  const user = await User.findOne({ email, password });
  if (!user) return NextResponse.json({ error: 'bad login' }, { status: 401 });
  return NextResponse.json({ id: user._id });
}
