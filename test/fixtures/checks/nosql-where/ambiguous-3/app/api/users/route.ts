import User from '@/models/User';
import { buildFilter } from '@/lib/filters';

export async function POST(request: Request) {
  const body = await request.json();
  return Response.json(await User.find(buildFilter(body)));
}
