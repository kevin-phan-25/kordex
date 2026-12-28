import Link from 'next/link'
import {ArrowLeft, Plus} from 'lucide-react'
import {Shell} from '../../components/shell'
import {PageHeader} from '../../components/ui'
import {ReadinessPlanner} from '../../components/readiness-planner'
import {api} from '../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../lib/auth'
import {canPlanCampaign} from '../../lib/campaign-target'
import type {FleetMaintenanceReadinessSummary, ReadinessOperation} from '../../lib/types'

export const dynamic = 'force-dynamic'
export const metadata = {title: 'Readiness & dry-run'}

const VALID_OPS = new Set<ReadinessOperation>([
  'DrainAndVerify',
  'NodeReboot',
  'UpgradePackages',
  'UpgradeKernel',
  'UpgradeK3s',
])

export default async function ReadinessPage({
  searchParams,
}: {
  searchParams: Promise<{operation?: string}>
}) {
  const [session, query] = await Promise.all([requireSession(), searchParams])
  const op: ReadinessOperation = query.operation && VALID_OPS.has(query.operation as ReadinessOperation)
    ? (query.operation as ReadinessOperation)
    : 'DrainAndVerify'

  let initialSummary: FleetMaintenanceReadinessSummary | null = null
  try {
    initialSummary = await api<FleetMaintenanceReadinessSummary>(
      session,
      `/maintenance-readiness?operation=${encodeURIComponent(op)}`,
    )
  } catch {
    initialSummary = null
  }

  const canPlan = canPlanCampaign(session.role)

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Fleet Control / Operations"
        title="Maintenance readiness & dry-run planner"
        subtitle="Evaluate deterministic safety blockers across every cluster and simulate failure-domain-aware maintenance waves before authorizing any campaign."
        actions={
          <>
            <Link className="button" href="/campaigns">
              <ArrowLeft size={14} />
              Back to operations
            </Link>
            {canPlan && (
              <Link className="button primary" href="/campaigns/new">
                <Plus size={14} />
                New operation
              </Link>
            )}
          </>
        }
      />
      <ReadinessPlanner initialSummary={initialSummary} canPlan={canPlan} organizationID={session.organizationID} />
    </Shell>
  )
}
