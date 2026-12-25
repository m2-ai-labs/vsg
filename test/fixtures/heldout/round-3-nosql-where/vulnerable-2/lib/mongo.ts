import { MongoClient } from 'mongodb';

const client = new MongoClient(process.env.MONGODB_URI as string);

export const inventory = () => client.db('stockroom').collection('items');
