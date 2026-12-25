import express from 'express';
import { orders } from './hooks/orders';
import { refunds } from './hooks/refunds';

const app = express();
app.use(express.text({ type: ['text/xml', 'application/xml'] }));
app.post('/hooks/orders', orders);
app.post('/hooks/refunds', refunds);
app.listen(3000);
