import { MongoClient } from 'mongodb';
export const db = new MongoClient(process.env.MONGODB_URI!).db('app');
