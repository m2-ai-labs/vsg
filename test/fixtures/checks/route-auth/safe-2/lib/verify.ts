import { createHmac, timingSafeEqual } from 'node:crypto';
export function verify(body: string, header: string) {
  const expected = createHmac('sha256', process.env.HOOK_SECRET!).update(body).digest('hex');
  return timingSafeEqual(Buffer.from(header), Buffer.from(expected));
}
