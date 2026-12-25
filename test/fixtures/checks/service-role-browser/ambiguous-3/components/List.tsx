'use client';
import { db } from '@/lib/db';
export function List() { db.from('a').select(); return null; }
