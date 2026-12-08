'use client'

import Link from 'next/link'
import {usePathname, useSearchParams} from 'next/navigation'
import {useLayoutEffect,useRef,useState} from 'react'
import {
  Activity,
  Bell,
  Boxes,
  CheckCheck,
  ChevronDown,
  Command,
  Grid2X2,
  HardDrive,
  Layers,
  LogOut,
  Menu,
  Moon,
  Monitor,
  PanelLeftClose,
  PanelLeftOpen,
  Server,
  Settings,
  Shield,
  ShieldAlert,
  Sun,
  Workflow,
  X,
} from 'lucide-react'
import {OrganizationSwitcher} from './organization-switcher'
import {GlobalSearch} from './global-search'
import {nextThemePreference, readThemePreference} from '../lib/theme'
import {submitLogoutAsDocumentNavigation} from '../lib/logout-navigation'

type Identity={name:string;email:string;role:string;subject:string}
type NavigationItem={label:string;href:string;Icon:typeof Grid2X2}
type NavigationGroup=NavigationItem&{children?:NavigationItem[];administratorOnly?:boolean}

const navigation:NavigationGroup[]=[
  {label:'Overview',href:'/overview',Icon:Grid2X2},
  {
    label:'Clusters',href:'/fleet?tab=clusters',Icon:Boxes,
    children:[
      {label:'Sites & fleets',href:'/fleet?tab=sites',Icon:Layers},
      {label:'Compatibility',href:'/compatibility',Icon:CheckCheck},
    ],
  },
  {label:'Nodes',href:'/fleet?tab=nodes',Icon:Server},
  {label:'Workloads',href:'/workloads',Icon:HardDrive},
  {
    label:'Maintenance',href:'/campaigns',Icon:Workflow,
    children:[
      {label:'Approvals',href:'/campaigns?filter=approval',Icon:CheckCheck},
      {label:'Recovery',href:'/recovery',Icon:ShieldAlert},
    ],
  },
  {label:'Activity',href:'/audit',Icon:Activity},
  {
    label:'Settings',href:'/settings/admin',Icon:Settings,administratorOnly:true,
    children:[
      {label:'Concurrency policy',href:'/settings/concurrency',Icon:Layers},
      {label:'Administration',href:'/settings/admin',Icon:Shield},
    ],
  },
]

function initials(name:string){
  return name.split(/[\s@._-]+/).filter(Boolean).slice(0,2).map(part=>part[0].toUpperCase()).join('')||'K'
}

export function Shell({children,brand,edition='Community',identity,organization,organizationName}:{children:React.ReactNode;brand:string;edition?:string;identity:Identity;organization:string;organizationName?:string}){
  const pathname=usePathname()
  const searchParams=useSearchParams()
  const [mobileOpen,setMobileOpen]=useState(false)
  const [collapsed,setCollapsed]=useState(false)
  const [expandedGroups,setExpandedGroups]=useState<Record<string,boolean>>({})
  const [signingOut,setSigningOut]=useState(false)
  const logoutStatus=useRef<HTMLDivElement>(null)
  useLayoutEffect(()=>{if(signingOut)logoutStatus.current?.focus()},[signingOut])
  function cycleTheme(){
    const current=readThemePreference(document.documentElement.dataset.theme)
    const next=nextThemePreference(current)
    document.documentElement.dataset.theme=next
    document.cookie=`kordex_theme=${next}; Max-Age=31536000; Path=/; SameSite=Lax${location.protocol==='https:'?'; Secure':''}`
  }

  function isActive(href:string){
    const [path,query='']=href.split('?')
    if(pathname!==path)return false
    return [...new URLSearchParams(query).entries()].every(([key,value])=>searchParams.get(key)===value)
  }

  function itemActive(item:NavigationGroup){
    if(item.label==='Nodes')return pathname.startsWith('/fleet/nodes')||(pathname==='/fleet'&&searchParams.get('tab')==='nodes')
    if(item.label==='Clusters')return pathname.startsWith('/fleet/clusters')||pathname==='/compatibility'||(pathname==='/fleet'&&['clusters','sites','fleets'].includes(searchParams.get('tab')??''))
    return isActive(item.href)
  }

  function groupActive(group:NavigationGroup){
    if(pathname===group.href.split('?')[0])return true
    return group.children?.some(child=>isActive(child.href))??false
  }

  function pageTitle(){
    if(pathname==='/connect-cluster')return 'Connect Cluster'
    if(pathname==='/workloads')return 'Workloads'
    if(pathname.startsWith('/settings/admin'))return 'Settings / Administration'
    if(pathname.startsWith('/settings/concurrency'))return 'Settings / Concurrency policy'
    if(pathname.startsWith('/compatibility'))return 'Clusters / Compatibility'
    if(pathname.startsWith('/fleet/clusters'))return 'Clusters / Cluster detail'
    if(pathname.startsWith('/fleet/nodes'))return 'Nodes / Node detail'
    if(pathname.startsWith('/fleet'))return ['clusters','sites','fleets'].includes(searchParams.get('tab')??'')?'Clusters':'Nodes'
    if(pathname.startsWith('/campaigns'))return searchParams.get('filter')==='approval'?'Maintenance / Approvals':'Maintenance / Campaigns'
    if(pathname.startsWith('/recovery'))return 'Maintenance / Recovery'
    if(pathname.startsWith('/audit'))return 'Activity / Audit history'
    return 'Overview'
  }

  const nameInitials=initials(identity.name)
  const visibleNavigation=navigation.filter(item=>!item.administratorOnly||identity.role==='administrator')

  function submitLogout(form:HTMLFormElement){
    setSigningOut(true)
    // Force a top-level POST. Client-side form interception can leave the
    // already-rendered authenticated shell visible after the session cookies
    // have been cleared by the 303 response.
    submitLogoutAsDocumentNavigation(form)
  }

  return <div className={`shell ${collapsed?'sidebar-collapsed':''}`} aria-busy={signingOut}>
    <div className={`mobile-scrim ${mobileOpen?'show':''}`} onClick={()=>setMobileOpen(false)}/>
    <aside className={`sidebar ${mobileOpen?'open':''}`} aria-label="Main navigation" aria-hidden={signingOut||undefined}>
      <Link className="brand" href="/overview" aria-label={`${brand} overview`}>
        <span className="brand-mark"><Command size={16}/></span>
        <span className="brand-name">{brand}</span>
      </Link>
      <div className="workspace">Workspace</div>
      <nav className="primary-navigation" aria-label="Primary">
        {visibleNavigation.map(item=>{
          const active=itemActive(item)
          const expanded=Boolean(item.children&&(expandedGroups[item.label]??groupActive(item)))
          return <div className={`nav-section ${expanded?'expanded':''}`} key={item.label}>
            <div className="nav-row">
              <Link
                className={`nav-link ${active?'active':''}`}
                href={item.href}
                aria-current={active?'page':undefined}
                title={item.label}
                onClick={()=>setMobileOpen(false)}
              >
                <item.Icon size={17}/><span className="nav-text">{item.label}</span>
              </Link>
              {item.children&&<button
                className="nav-expand"
                type="button"
                aria-label={`${expanded?'Collapse':'Expand'} ${item.label} links`}
                aria-expanded={expanded}
                title={`${expanded?'Collapse':'Expand'} ${item.label}`}
                onClick={()=>setExpandedGroups(current=>({...current,[item.label]:!expanded}))}
              ><ChevronDown size={14}/></button>}
            </div>
            {item.children&&expanded&&<div className="sub-navigation">
              {item.children.map(child=><Link
                key={child.href}
                className={`sub-nav-link ${isActive(child.href)?'active':''}`}
                href={child.href}
                aria-current={isActive(child.href)?'page':undefined}
                onClick={()=>setMobileOpen(false)}
              ><child.Icon size={14}/><span>{child.label}</span></Link>)}
            </div>}
          </div>
        })}
      </nav>
      <div className="sidebar-foot">
        <div className="profile">
          <span className="avatar" aria-hidden="true">{nameInitials}</span>
          <div className="profile-copy">
            <div className="profile-name" title={identity.name}>{identity.name}</div>
            <div className="profile-role">{identity.role} · {identity.email||identity.subject}</div>
          </div>
          <form action="/api/auth/logout" method="post" onSubmit={event=>{event.preventDefault();submitLogout(event.currentTarget)}}>
            <button className="icon-button" aria-label="Sign out" title="Sign out" disabled={signingOut}><LogOut size={15}/></button>
          </form>
        </div>
      </div>
    </aside>
    <main className={`main ${collapsed?'collapsed':''}`} aria-hidden={signingOut||undefined}>
      <header className="topbar">
        <div className="breadcrumbs">
          <button className="icon-button mobile-menu" aria-label={mobileOpen?'Close navigation':'Open navigation'} onClick={()=>setMobileOpen(!mobileOpen)}>
            {mobileOpen?<X size={18}/>:<Menu size={18}/>}
          </button>
          <button className="icon-button desktop-collapse" aria-label={collapsed?'Expand navigation':'Collapse navigation'} title={collapsed?'Expand navigation':'Collapse navigation'} onClick={()=>setCollapsed(!collapsed)}>
            {collapsed?<PanelLeftOpen size={17}/>:<PanelLeftClose size={17}/>}
          </button>
          <span className="breadcrumb-root">Kordex</span><span aria-hidden="true">/</span><strong>{pageTitle()}</strong>
        </div>
        <div className="top-actions">
          <GlobalSearch/>
          <span className="edition-badge">{edition}</span>
          <OrganizationSwitcher activeID={organization} activeName={organizationName||'Organization'}/>
          <Link className="icon-button" href="/audit" aria-label="Activity and notifications" title="Activity"><Bell size={17}/></Link>
          <button className="icon-button theme-button" type="button" onClick={cycleTheme} aria-label="Cycle color theme" title="Cycle color theme">
            <Monitor className="theme-icon theme-icon-system" size={17}/><Moon className="theme-icon theme-icon-dark" size={17}/><Sun className="theme-icon theme-icon-light" size={17}/>
          </button>
          <span className="avatar header-avatar" aria-hidden="true">{nameInitials}</span>
        </div>
      </header>
      <div className="main-inner">{signingOut?null:children}<div className="footer-note">{brand} · Inventory freshness is shown with each observation</div></div>
    </main>
    {signingOut&&<div ref={logoutStatus} className="logout-overlay" role="status" aria-live="polite" tabIndex={-1}>Signing out and clearing this session…</div>}
  </div>
}
