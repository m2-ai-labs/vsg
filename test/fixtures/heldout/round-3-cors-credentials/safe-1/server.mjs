import express from 'express';
import cors from 'cors';

const allowed = new Set(['https://app.acme.io', 'https://admin.acme.io']);
const preview = /^https:\/\/pr-\d+\.preview\.acme\.io$/;

const app = express();
app.use(cors({
  origin(origin, callback) {
    callback(null, !!origin && (allowed.has(origin) || preview.test(origin)));
  },
  credentials: true,
}));
app.listen(3000);
