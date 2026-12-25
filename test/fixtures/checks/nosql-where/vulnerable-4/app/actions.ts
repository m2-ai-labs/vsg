'use server';
import { Order } from '@/models/Order';

export async function signIn(username: string, otp: string) {
  return Order.db.collection('accounts').findOne({ username: username, otp: otp });
}

export async function report(field: string) {
  return Order.aggregate([{ $project: { value: { $function: { body: `function(d) { return d.${field}; }`, args: ['$$ROOT'], lang: 'js' } } } }]);
}
