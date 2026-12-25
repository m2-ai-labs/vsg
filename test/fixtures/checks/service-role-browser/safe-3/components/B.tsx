'use client';
import { Order } from '@/lib/admin';
export function B({ o }: { o: Order }) { return <p>{o.id}</p>; }
