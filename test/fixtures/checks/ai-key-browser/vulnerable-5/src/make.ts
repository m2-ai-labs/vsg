import OpenAI from 'openai';
const DEFAULT_KEY = 'not-a-real-key-000';
export const make = (key?: string) => new OpenAI({ apiKey: key || DEFAULT_KEY, dangerouslyAllowBrowser: true });
