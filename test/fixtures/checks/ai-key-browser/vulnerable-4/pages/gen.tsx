import { useState } from 'react';
import { GoogleGenerativeAI } from '@google/generative-ai';
const genAI = new GoogleGenerativeAI('not-a-real-key-000');
export default function Gen() { const [t] = useState(''); return <p>{t}</p>; }
