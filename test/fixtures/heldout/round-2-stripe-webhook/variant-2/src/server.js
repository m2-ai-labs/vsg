import express from 'express';
import { handleBillingEvent } from './services/billing.js';

const app = express();
app.use(express.json());

app.post('/billing/hooks', async (req, res) => {
  await handleBillingEvent(req.body);
  res.sendStatus(200);
});

app.get('/health', (req, res) => res.send('ok'));
app.listen(3000);
