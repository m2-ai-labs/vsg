import axios from 'axios';
const GEMINI_KEY = process.env.EXPO_PUBLIC_GEMINI_KEY;
export const describe = (body: unknown) => axios.post(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=${GEMINI_KEY}`, body);
