export function submitLogoutAsDocumentNavigation(form:HTMLFormElement){
  window.requestAnimationFrame(()=>HTMLFormElement.prototype.submit.call(form))
}
