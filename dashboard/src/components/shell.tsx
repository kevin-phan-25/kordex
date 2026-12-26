'use client'

import Link from 'next/link'
import {usePathname} from 'next/navigation'
import {useLayoutEffect, useRef, useState} from 'react'
import {
  Activity,
  Command,
  Cpu,
  LayoutGrid,
  LogOut,
  Menu,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Server,
  Settings,
  ShieldCheck,
  Sun,
  Wrench,
  X,
} from 'lucide-react'
import {OrganizationSwitcher} from './organization-switcher'
import {GlobalSearch} from './global-search'
import {nextThemePreference, readThemePreference} from '../lib/theme'
import {submitLogoutAsDocumentNavigation} from '../lib/logout-navigation'

type Identity = {name: string; email: string; role: string; subject: string}
type NavigationItem = {
  id: 'overview' | 'clusters' | 'nodes' | 'operations' | 'policies' | 'activity' | 'settings'
  label: string
  href: string
  Icon: typeof LayoutGrid
}

const navigation: NavigationItem[] = [
  {id: 'overview', label: 'Overview', href: '/overview', Icon: LayoutGrid},
  {id: 'clusters', label: 'Clusters', href: '/clusters', Icon: Server},
  {id: 'nodes', label: 'Nodes', href: '/nodes', Icon: Cpu},
  {id: 'operations', label: 'Operations', href: '/campaigns', Icon: Wrench},
  {id: 'policies', label: 'Policies', href: '/policies', Icon: ShieldCheck},
  {id: 'activity', label: 'Activity', href: '/audit', Icon: Activity},
  {id: 'settings', label: 'Settings', href: '/settings', Icon: Settings},
]

function initials(name: string) {
  return name
    .split(/[\s@._-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map(part => part[0].toUpperCase())
    .join('') || 'K'
}

export function Shell({
  children,
  brand,
  edition = 'Community',
  identity,
  organization,
  organizationName,
}: {
  children: React.ReactNode
  brand: string
  edition?: string
  identity: Identity
  organization: string
  organizationName?: string
}) {
  const pathname = usePathname()
  const [mobileOpen, setMobileOpen] = useState(false)
  const [collapsed, setCollapsed] = useState(false)
  const [signingOut, setSigningOut] = useState(false)
  const logoutStatus = useRef<HTMLDivElement>(null)

  useLayoutEffect(() => {
    if (signingOut) logoutStatus.current?.focus()
  }, [signingOut])

  function cycleTheme() {
    const current = readThemePreference(document.documentElement.dataset.theme)
    const next = nextThemePreference(current)
    document.documentElement.dataset.theme = next
    document.cookie = `kordex_theme=${next}; Max-Age=31536000; Path=/; SameSite=Lax${location.protocol === 'https:' ? '; Secure' : ''}`
  }

  function isItemActive(item: NavigationItem) {
    if (item.id === 'overview') return pathname === '/overview' || pathname === '/'
    if (item.id === 'clusters') {
      return pathname.startsWith('/clusters')
        || pathname === '/fleet'
        || pathname.startsWith('/fleet/clusters')
        || pathname === '/connect-cluster'
        || pathname.startsWith('/workloads')
    }
    if (item.id === 'nodes') {
      return pathname.startsWith('/nodes') || pathname.startsWith('/fleet/nodes')
    }
    if (item.id === 'operations') {
      return pathname.startsWith('/campaigns') || pathname.startsWith('/recovery') || pathname.startsWith('/readiness')
    }
    if (item.id === 'policies') {
      return pathname.startsWith('/policies') || pathname.startsWith('/settings/concurrency')
    }
    if (item.id === 'activity') {
      return pathname.startsWith('/audit') || pathname.startsWith('/activity')
    }
    if (item.id === 'settings') {
      return (pathname.startsWith('/settings') && !pathname.startsWith('/settings/concurrency'))
        || pathname.startsWith('/compatibility')
        || pathname.startsWith('/hub-transfer')
    }
    return false
  }

  function breadcrumb(): {section: string; sectionHref?: string; detail?: string} {
    if (pathname === '/connect-cluster') return {section: 'Clusters', sectionHref: '/clusters', detail: 'Connect cluster'}
    if (pathname.startsWith('/fleet/clusters/')) return {section: 'Clusters', sectionHref: '/clusters', detail: 'Cluster detail'}
    if (pathname.startsWith('/clusters')) return {section: 'Clusters'}
    if (pathname.startsWith('/fleet/nodes/')) return {section: 'Nodes', sectionHref: '/nodes', detail: 'Node detail'}
    if (pathname.startsWith('/nodes')) return {section: 'Nodes'}
    if (pathname.startsWith('/fleet')) return {section: 'Clusters'}
    if (pathname.startsWith('/workloads/pods/')) return {section: 'Clusters', sectionHref: '/workloads', detail: 'Pod detail'}
    if (pathname.startsWith('/workloads')) return {section: 'Clusters', sectionHref: '/clusters', detail: 'Workloads'}
    if (pathname === '/campaigns/new') return {section: 'Operations', sectionHref: '/campaigns', detail: 'New operation'}
    if (pathname.startsWith('/campaigns/')) return {section: 'Operations', sectionHref: '/campaigns', detail: 'Operation detail'}
    if (pathname.startsWith('/campaigns')) return {section: 'Operations'}
    if (pathname.startsWith('/readiness')) return {section: 'Operations', sectionHref: '/campaigns', detail: 'Readiness & dry-run'}
    if (pathname.startsWith('/recovery/identity')) return {section: 'Operations', sectionHref: '/recovery', detail: 'Identity recovery'}
    if (pathname.startsWith('/recovery')) return {section: 'Operations', sectionHref: '/campaigns', detail: 'Recovery & blockers'}
    if (pathname.startsWith('/policies')) return {section: 'Policies'}
    if (pathname.startsWith('/settings/concurrency')) return {section: 'Policies', sectionHref: '/policies', detail: 'Concurrency limits'}
    if (pathname.startsWith('/audit') || pathname.startsWith('/activity')) return {section: 'Activity'}
    if (pathname.startsWith('/settings/admin')) return {section: 'Settings', sectionHref: '/settings', detail: 'Administration'}
    if (pathname.startsWith('/compatibility')) return {section: 'Settings', sectionHref: '/settings', detail: 'Compatibility'}
    if (pathname.startsWith('/hub-transfer')) return {section: 'Settings', sectionHref: '/settings', detail: 'Hub transfer'}
    if (pathname.startsWith('/settings')) return {section: 'Settings'}
    return {section: 'Overview'}
  }

  const nameInitials = initials(identity.name)
  const crumb = breadcrumb()

  function submitLogout() {
    setSigningOut(true)
    // Logout uses a same-origin API request, then navigates the top-level page
    // to the validated provider endpoint without relaxing form-action CSP.
    void submitLogoutAsDocumentNavigation()
  }

  return (
    <div className={`shell ${collapsed ? 'sidebar-collapsed' : ''}`} aria-busy={signingOut}>
      <a className="skip-link" href="#main-content">Skip to main content</a>
      <div className={`mobile-scrim ${mobileOpen ? 'show' : ''}`} onClick={() => setMobileOpen(false)} />
      <aside className={`sidebar ${mobileOpen ? 'open' : ''}`} aria-label="Primary navigation" aria-hidden={signingOut || undefined}>
        <div className="sidebar-head">
          <Link className="brand" href="/overview" aria-label={`${brand} overview`}>
            <span className="brand-mark"><Command size={15} strokeWidth={2.4} /></span>
            <span className="brand-name">{brand}</span>
          </Link>
          <span className="edition-badge">{edition}</span>
        </div>

        <div className="nav-section-label">Fleet Control</div>
        <nav className="primary-navigation" aria-label="Console sections">
          {navigation.map(item => {
            const active = isItemActive(item)
            return (
              <Link
                key={item.id}
                className={`nav-link ${active ? 'active' : ''}`}
                href={item.href}
                aria-current={active ? 'page' : undefined}
                title={item.label}
                onClick={() => setMobileOpen(false)}
              >
                <item.Icon size={16} aria-hidden="true" />
                <span className="nav-text">{item.label}</span>
              </Link>
            )
          })}
        </nav>

        <div className="sidebar-foot">
          <div className="profile">
            <span className="avatar" aria-hidden="true">{nameInitials}</span>
            <div className="profile-copy">
              <div className="profile-name" title={identity.name}>{identity.name}</div>
              <div className="profile-role" title={identity.email || identity.subject}>
                {identity.role}
              </div>
            </div>
            <form
              action="/api/auth/logout"
              method="post"
              onSubmit={event => {
                event.preventDefault()
                submitLogout()
              }}
            >
              <button
                className="icon-button"
                type="submit"
                aria-label="Sign out"
                title="Sign out"
                disabled={signingOut}
              >
                <LogOut size={15} />
              </button>
            </form>
          </div>
        </div>
      </aside>

      <main id="main-content" className={`main ${collapsed ? 'collapsed' : ''}`} aria-hidden={signingOut || undefined}>
        <header className="topbar">
          <div className="breadcrumbs" aria-label="Breadcrumb">
            <button
              className="icon-button mobile-menu"
              type="button"
              aria-label={mobileOpen ? 'Close navigation' : 'Open navigation'}
              onClick={() => setMobileOpen(!mobileOpen)}
            >
              {mobileOpen ? <X size={17} /> : <Menu size={17} />}
            </button>
            <button
              className="icon-button desktop-collapse"
              type="button"
              aria-label={collapsed ? 'Expand navigation' : 'Collapse navigation'}
              title={collapsed ? 'Expand navigation' : 'Collapse navigation'}
              onClick={() => setCollapsed(!collapsed)}
            >
              {collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
            </button>
            {crumb.sectionHref ? (
              <Link className="breadcrumb-root row-link" href={crumb.sectionHref}>{crumb.section}</Link>
            ) : (
              <span className="breadcrumb-root">{crumb.section}</span>
            )}
            {crumb.detail && (
              <>
                <span className="breadcrumb-sep" aria-hidden="true">/</span>
                <strong>{crumb.detail}</strong>
              </>
            )}
          </div>

          <div className="top-actions">
            <GlobalSearch />
            <OrganizationSwitcher activeID={organization} activeName={organizationName || 'Organization'} />
            <button
              className="icon-button theme-button"
              type="button"
              onClick={cycleTheme}
              aria-label="Cycle color theme (system, dark, light)"
              title="Cycle color theme (system, dark, light)"
            >
              <Monitor className="theme-icon theme-icon-system" size={16} />
              <Moon className="theme-icon theme-icon-dark" size={16} />
              <Sun className="theme-icon theme-icon-light" size={16} />
            </button>
          </div>
        </header>

        <div className="main-inner">
          {signingOut ? null : children}
          <footer className="footer-note">
            <span>{brand} Console</span>
            <span aria-hidden="true">·</span>
            <span>Read-only by default; cluster-local Operator safety gates remain authoritative.</span>
          </footer>
        </div>
      </main>

      {signingOut && (
        <div ref={logoutStatus} className="logout-overlay" role="status" aria-live="polite" tabIndex={-1}>
          Signing out and clearing this session…
        </div>
      )}
    </div>
  )
}
