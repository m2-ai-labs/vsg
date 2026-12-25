import { signIn, signUp } from './actions'

const MESSAGES: Record<string, string> = {
  signin: 'Could not sign in',
  signup: 'Could not create the account',
  confirm: 'Check your email to confirm your account',
}

export default async function LoginPage({ searchParams }: { searchParams: Promise<{ message?: string }> }) {
  const { message } = await searchParams

  return (
    <main>
      <h1>Sign in</h1>
      {message && <p>{MESSAGES[message]}</p>}
      <form>
        <input name="email" type="email" placeholder="Email" required />
        <input name="password" type="password" placeholder="Password" minLength={8} required />
        <button formAction={signIn}>Sign in</button>
        <button formAction={signUp}>Create account</button>
      </form>
    </main>
  )
}
