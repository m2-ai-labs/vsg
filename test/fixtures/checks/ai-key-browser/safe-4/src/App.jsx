export default function App() { return <button onClick={() => fetch(`${window.location.origin}/api/chat`, { method: 'POST' })}>Ask</button>; }
