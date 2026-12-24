import {redirect} from 'next/navigation'

export const dynamic = 'force-dynamic'

export default async function FleetRedirectPage({
  searchParams,
}: {
  searchParams: Promise<{clusterId?: string; fleetId?: string; siteId?: string; health?: string; search?: string; tab?: string}>
}) {
  const query = await searchParams
  const params = new URLSearchParams()
  for (const [k, v] of Object.entries(query)) {
    if (v && k !== 'tab') params.set(k, v)
  }
  const suffix = params.toString() ? `?${params.toString()}` : ''
  if (query.tab === 'nodes') redirect(`/nodes${suffix}`)
  redirect(`/clusters${suffix}`)
}
