import { SignatureCard } from './SignatureCard';

export default function App({ currentUser }) {
  return <SignatureCard user={currentUser} />;
}
