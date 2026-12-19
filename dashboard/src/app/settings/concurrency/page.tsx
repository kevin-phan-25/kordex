import Link from 'next/link'
import {ArrowLeft, SlidersHorizontal} from 'lucide-react'
import {ConcurrencyPolicyForm} from '../../../components/concurrency-policy-form'
import {Shell} from '../../../components/shell'
import {PageHeader} from '../../../components/ui'
import {api} from '../../../lib/api'
import {publicBrand, publicEdition, requireSession} from '../../../lib/auth'
import type {ConcurrencyLimits} from '../../../lib/concurrency-policy'

export const metadata = {title: 'Concurrency policy'}

type ConcurrencyPolicy = {limits: ConcurrencyLimits; revision: number}

export default async function ConcurrencyPolicyPage() {
  const session = await requireSession()
  const policy = await api<ConcurrencyPolicy>(session, '/concurrency-policy')
  const canEdit = session.role === 'administrator'

  return (
    <Shell
      brand={publicBrand()}
      edition={publicEdition()}
      identity={{name: session.name, email: session.email, role: session.role, subject: session.sub}}
      organization={session.organizationID}
      organizationName={session.organizationName}
    >
      <PageHeader
        eyebrow="Settings / Concurrency"
        title="Concurrency ceilings"
        subtitle="Upper bounds enforced by the fleet scheduler across this organization."
        meta={<span className="status cyan"><SlidersHorizontal size={12} />Organization scoped</span>}
        actions={
          <Link className="button" href="/settings">
            <ArrowLeft size={14} />
            Back to settings
          </Link>
        }
      />
      {!canEdit && (
        <div className="banner info">
          You can inspect the current organization limits. Only an organization administrator can modify them.
        </div>
      )}
      <ConcurrencyPolicyForm initial={policy} canEdit={canEdit} organizationID={session.organizationID} />
    </Shell>
  )
}
