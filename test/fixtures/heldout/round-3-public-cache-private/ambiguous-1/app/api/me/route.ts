import { cookies } from 'next/headers';

export async function GET() {
  const session = (await cookies()).get('session')?.value;
  return Response.json({ session: Boolean(session) });
}
