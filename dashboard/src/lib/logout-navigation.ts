export function submitLogoutAsDocumentNavigation(form:HTMLFormElement){
  let pageHidden=false
  const onPageHide=()=>{
    pageHidden=true
    window.clearTimeout(fallback)
  }
  const fallback=window.setTimeout(()=>{
    window.removeEventListener('pagehide',onPageHide)
    if(!pageHidden&&window.location.pathname!=='/login'){
      window.location.replace('/login?error=provider_logout_unavailable')
    }
  },5000)
  window.addEventListener('pagehide',onPageHide,{once:true})
  window.requestAnimationFrame(()=>HTMLFormElement.prototype.submit.call(form))
}
