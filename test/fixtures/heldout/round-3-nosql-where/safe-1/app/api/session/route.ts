import { NextResponse } from 'next/server';
import bcrypt from 'bcryptjs';
import { connect } from '@/lib/db';
import { Member } from '@/models/Member';
import { signInSchema } from '@/lib/validation';

export async function POST(request: Request) {
  const input = signInSchema.parse(await request.json());
  await connect();

  const member = await Member.findOne({ email: input.email });
  if (!member || !(await bcrypt.compare(input.password, member.passwordHash))) {
    return NextResponse.json({ error: 'Invalid sign-in' }, { status: 401 });
  }
  return NextResponse.json({ id: member.id });
}
