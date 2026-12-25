import cors from 'cors';
import express from 'express';

const app = express();
const whitelist = new Set(['https://app.example.com']);
app.use(cors({
  credentials: true,
  origin(origin, callback) {
    if (!origin || whitelist.has(origin)) return callback(null, true);
    callback(new Error('Not allowed by CORS'));
  },
}));
