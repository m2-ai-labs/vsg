import OpenAI from 'openai';
export const make = (userApiKey: string) => new OpenAI({ apiKey: userApiKey, dangerouslyAllowBrowser: true });
