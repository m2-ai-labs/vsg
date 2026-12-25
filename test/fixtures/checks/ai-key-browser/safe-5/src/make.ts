import OpenAI from 'openai';
import { get } from 'idb-keyval';
import { openDB } from 'idb';
export const make = async (slot: string) => new OpenAI({ apiKey: await get(slot), dangerouslyAllowBrowser: true });
export const other = async (slot: string) => {
  const db = await openDB('app', 1);
  const row = await db.get('settings', slot);
  return new OpenAI({ apiKey: row.value, dangerouslyAllowBrowser: true });
};
