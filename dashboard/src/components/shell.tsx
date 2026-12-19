'use client'

import Link from 'next/link'
import {usePathname} from 'next/navigation'
import {useLayoutEffect, useRef, useState} from 'react'
import {
  Activity,
  Command,
  Grid2X2,
  HardDrive,
  LogOut,
  Menu,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Server,
  Settings,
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
  id: 'overview' | 'infrastructure' | 'workloads' | 'maintenance' | 'audit' | 'settings'
  label: string
  href: string
  Icon: typeof Grid2X2
}

const navigation: NavigationItem[] = [
  {id: 'overview', label: 'Overview', href: '/overview', Icon: Grid2X2},
  {id: 'infrastructure', label: 'Infrastructure', href: '/fleet?tab=clusters', Icon: Server},
  {id: 'workloads', label: 'Workloads', href: '/workloads', Icon: HardDrive},
  {id: 'maintenance', label: 'Maintenance', href: '/campaigns', Icon: Wrench},
  {id: 'audit', label: 'Audit', href: '/audit', Icon: Activity},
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
    if (item.id === 'infrastructure') {
      return pathname.startsWith('/fleet') || pathname === '/connect-cluster' || pathname.startsWith('/compatibility')
    }
    if (item.id === 'workloads') return pathname.startsWith('/workloads')
    if (item.id === 'maintenance') return pathname.startsWith('/campaigns') || pathname.startsWith('/recovery')
    if (item.id === 'audit') return pathname.startsWith('/audit')
    if (item.id === 'settings') return pathname.startsWith('/settings')
    return false
  }

  function breadcrumb(): {section: string; detail?: string} {
    if (pathname === '/connect-cluster') return {section: 'Infrastructure', detail: 'Connect cluster'}
    if (pathname.startsWith('/fleet/clusters/')) return {section: 'Infrastructure', detail: 'Cluster'}
    if (pathname.startsWith('/fleet/nodes/')) return {section: 'Infrastructure', detail: 'Node'}
    if (pathname.startsWith('/compatibility')) return {section: 'Infrastructure', detail: 'Compatibility'}
    if (pathname.startsWith('/fleet')) return {section: 'Infrastructure'}
    if (pathname.startsWith('/workloads/pods/')) return {section: 'Workloads', detail: 'Pod'}
    if (pathname.startsWith('/workloads')) return {section: 'Workloads'}
    if (pathname === '/campaigns/new') return {section: 'Maintenance', detail: 'Plan'}
    if (pathname.startsWith('/campaigns/')) return {section: 'Maintenance', detail: 'Run detail'}
    if (pathname.startsWith('/campaigns')) return {section: 'Maintenance'}
    if (pathname.startsWith('/recovery/identity')) return {section: 'Maintenance', detail: 'Identity recovery'}
    if (pathname.startsWith('/recovery')) return {section: 'Maintenance', detail: 'Blocked & failed'}
    if (pathname.startsWith('/audit')) return {section: 'Audit'}
    if (pathname.startsWith('/settings/admin')) return {section: 'Settings', detail: 'Administration'}
    if (pathname.startsWith('/settings/concurrency')) return {section: 'Settings', detail: 'Concurrency'}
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
          <div className="breadcrumbs">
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
            <span className="breadcrumb-root">{crumb.section}</span>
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
              aria-label="Cycle color theme (dark, light, system)"
              title="Cycle color theme"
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
            <span>Observations are read-only; local operator safety checks remain authoritative.</span>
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
