import OpenAI from 'openai';
import { useSettings } from './settings';
export function Top() {
  const settings = useSettings();
  return <button onClick={() => new OpenAI({ apiKey: settings.openaiKey, dangerouslyAllowBrowser: true }).models.list()}>Go</button>;
}
