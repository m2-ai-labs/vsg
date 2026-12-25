import { useEffect, useState } from 'react';
import { loadStats } from '../services/stats';
export function useStats() {
  const [n, setN] = useState(0);
  useEffect(() => { loadStats().then(setN); }, []);
  return n;
}
