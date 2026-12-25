import express from 'express';
import { catalogRouter } from './routes';

const app = express();
app.use('/api', catalogRouter);
app.listen(4000);
