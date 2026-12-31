const unavailablePath = '/login?error=provider_logout_unavailable'

function validatedLogoutURL(value: unknown): string {
  if (typeof value !== 'string') throw new Error('Logout destination is unavailable')
  const destination = new URL(value)
  if (destination.protocol !== 'https:' || destination.username || destination.password || destination.hash) {
    throw new Error('Logout destination is invalid')
  }
  return destination.toString()
}

export async function submitLogoutAsDocumentNavigation() {
  let pageHidden = false
  const onPageHide = () => {
    pageHidden = true
    window.clearTimeout(fallback)
  }
  const fallback = window.setTimeout(() => {
    window.removeEventListener('pagehide', onPageHide)
    if (!pageHidden && window.location.pathname !== '/login') window.location.replace(unavailablePath)
  }, 15000)
  window.addEventListener('pagehide', onPageHide, {once: true})

  try {
    const response = await fetch('/api/auth/logout', {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
      headers: {accept: 'application/json'},
    })
    if (!response.ok) {
      let failurePath = unavailablePath
      try {
        const body = await response.json() as {error?: unknown}
        if (body.error === 'proxy_auth_failed') failurePath = '/login?error=proxy_auth_failed'
      } catch {}
      if (!pageHidden && window.location.pathname !== '/login') window.location.replace(failurePath)
      return
    }
    const result = await response.json() as {logoutUrl?: unknown}
    window.location.assign(validatedLogoutURL(result.logoutUrl))
  } catch {
    if (!pageHidden && window.location.pathname !== '/login') window.location.replace(unavailablePath)
  } finally {
    window.clearTimeout(fallback)
    window.removeEventListener('pagehide', onPageHide)
  }
}
