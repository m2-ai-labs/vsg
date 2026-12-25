import type { Request, Response } from 'express';
import { database } from '../store';

export async function listProducts(req: Request, res: Response) {
  const filters = req.query;
  const products = await database.collection('products').find(filters).toArray();
  res.json(products);
}
