import { checkKey } from './key';
import { step1 } from './step1';
export async function actor(req: Request, id: string) {
  if (req.headers.get('x-api-key')) return checkKey(req);
  return step1(id);
}
