import type { Request, Response } from 'express';
import { parseStringPromise } from 'xml2js';

export async function refunds(req: Request, res: Response) {
  const payload = await parseStringPromise(req.body);
  res.json({ id: payload?.refund?.id?.[0] });
}
