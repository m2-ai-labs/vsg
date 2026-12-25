import { Router } from 'express';
import { listProducts } from './controllers/catalog';

export const catalogRouter = Router();

catalogRouter.get('/products', listProducts);
