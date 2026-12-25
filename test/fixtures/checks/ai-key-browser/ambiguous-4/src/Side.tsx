import OpenAI from 'openai';
import { useContext } from 'react';
import { Settings } from './settings';
export function Side() {
  const { userApiKey } = useContext(Settings);
  return <button onClick={() => new OpenAI({ apiKey: userApiKey, dangerouslyAllowBrowser: true }).models.list()}>Go</button>;
}
