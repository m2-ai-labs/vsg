import { relay } from './api-client';
export default function App() {
  return <button onClick={() => relay.models.list()}>Models</button>;
}
