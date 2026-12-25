import { prepareSignature } from './lib/prepareSignature';

export function SignatureCard({ user }) {
  return (
    <footer
      dangerouslySetInnerHTML={{ __html: prepareSignature(user.signature) }}
    />
  );
}
