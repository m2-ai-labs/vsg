'use client';
import type { Profile } from '@/lib/admin';
export function A({ p }: { p: Profile }) { return <p>{p.id}</p>; }
