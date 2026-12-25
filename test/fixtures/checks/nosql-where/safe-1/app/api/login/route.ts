import { z } from 'zod';
import User from '@/models/User';

const Login = z.object({ email: z.string().email(), password: z.string().min(8) });

export async function POST(request: Request) {
  const parsed = Login.safeParse(await request.json());
  if (!parsed.success) return new Response('bad input', { status: 400 });
  const { email, password } = parsed.data;
  await User.findOne({ email, password });
  return Response.json({ ok: true });
}
