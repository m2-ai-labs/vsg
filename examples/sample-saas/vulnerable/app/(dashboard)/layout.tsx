import { Nav } from '@/components/nav'
import { requireUser } from '@/lib/auth'

export default async function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { user } = await requireUser()

  return (
    <>
      <Nav email={user.email ?? ''} />
      <main>{children}</main>
    </>
  )
}
