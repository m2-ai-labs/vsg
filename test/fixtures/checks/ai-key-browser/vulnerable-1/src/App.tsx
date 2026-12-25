import { ask } from './lib/openai';
export default function App() { return <button onClick={() => ask('hi')}>Ask</button>; }
