import express from 'express';
import cors from 'cors';

const origins = (process.env.ALLOWED_ORIGINS ?? '').split(',');

const app = express();
app.use(cors({ origin: origins, credentials: true }));
app.listen(3000);
