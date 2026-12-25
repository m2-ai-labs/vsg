'use client';
import { useStats } from '@/hooks/useStats';
export function Dashboard() { return <p>{useStats()}</p>; }
