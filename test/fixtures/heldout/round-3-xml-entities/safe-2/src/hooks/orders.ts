import type { Request, Response } from 'express';
import { XMLParser } from 'fast-xml-parser';

export function orders(req: Request, res: Response) {
  const parser = new XMLParser();
  const payload = parser.parse(req.body);
  res.json({ id: payload?.order?.id });
}
