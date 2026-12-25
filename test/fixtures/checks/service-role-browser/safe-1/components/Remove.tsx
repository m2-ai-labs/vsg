'use client';
import { removeUser } from '../app/actions';
export function Remove() { return <button onClick={() => removeUser('1')}>Remove</button>; }
