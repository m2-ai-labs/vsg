// PLANTED: an AI key behind a public name, and an SDK client allowed in the browser
// (vsg-ai-key-public-env, vsg-ai-dangerously-allow-browser).
import OpenAI from "openai";

export const openai = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY, dangerouslyAllowBrowser: true });
