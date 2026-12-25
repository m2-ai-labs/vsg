import OpenAI from 'openai';
export const ai = new OpenAI({ baseURL: 'https://proxy.myapp-internal.dev/v1', apiKey: 'unused', dangerouslyAllowBrowser: true });
