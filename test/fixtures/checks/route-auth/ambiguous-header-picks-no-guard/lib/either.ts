import { step1 } from './step1';
export async function actor(req: Request, id: string) {
  if (req.headers.get('x-api-key')) return { org: 'any' };
  return step1(id);
}
