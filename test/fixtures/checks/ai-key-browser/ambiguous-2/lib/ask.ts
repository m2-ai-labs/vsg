export const ask = (q: string, token: string) => fetch('https://api.openai.com/v1/responses', { method: 'POST', headers: { Authorization: `Bearer ${token}` } });
