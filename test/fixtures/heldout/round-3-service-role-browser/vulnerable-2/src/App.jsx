import { db } from './services/database';
export default function App() {
  return <button onClick={() => db.from('todos').delete().neq('id', 0)}>Clear</button>;
}
