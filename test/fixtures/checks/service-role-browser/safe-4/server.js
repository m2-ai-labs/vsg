import express from 'express';
import { adminDb } from './lib/db.js';
const app = express();
app.get('/health', async (req, res) => { await adminDb.from('a').select(); res.send('ok'); });
app.listen(3000);
