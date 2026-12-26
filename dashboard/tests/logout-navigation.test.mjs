import assert from 'node:assert/strict'
import {test} from 'node:test'
import {submitLogoutAsDocumentNavigation} from '../src/lib/logout-navigation.ts'
import {contentSecurityPolicy} from '../src/lib/content-security-policy.ts'

async function runWithBrowser(response){
  const originalWindow=globalThis.window
  const originalFetch=globalThis.fetch
  const calls=[]
  const listeners=new Map()
  globalThis.window={
    location:{pathname:'/overview',assign(value){calls.push(['assign',value])},replace(value){calls.push(['replace',value])}},
    setTimeout(callback,delay){calls.push(['timeout',delay]);return 1},
    clearTimeout(id){calls.push(['clearTimeout',id])},
    addEventListener(name,callback){listeners.set(name,callback)},
    removeEventListener(name){listeners.delete(name)},
  }
  globalThis.fetch=async (...args)=>{calls.push(['fetch',...args]);return response}
  try{await submitLogoutAsDocumentNavigation();return calls}
  finally{
    if(originalWindow===undefined)delete globalThis.window
    else globalThis.window=originalWindow
    globalThis.fetch=originalFetch
  }
}

test('normal logout uses same-origin POST then navigates to the server-validated OIDC URL',async()=>{
  const calls=await runWithBrowser({ok:true,json:async()=>({logoutUrl:'https://id.example.test/tenant/logout?client_id=kordex&post_logout_redirect_uri=https%3A%2F%2Fapp.example.test%2Flogin'})})
  const fetchCall=calls.find(call=>call[0]==='fetch')
  assert.equal(fetchCall[1],'/api/auth/logout')
  assert.deepEqual(fetchCall[2],{
    method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',referrerPolicy:'no-referrer',headers:{accept:'application/json'},
  })
  assert.deepEqual(calls.find(call=>call[0]==='assign'),['assign','https://id.example.test/tenant/logout?client_id=kordex&post_logout_redirect_uri=https%3A%2F%2Fapp.example.test%2Flogin'])
  assert.equal(calls.some(call=>call[0]==='replace'),false)
})

test('provider failure returns the user to the local failure page after clearing the session',async()=>{
  const calls=await runWithBrowser({ok:false,status:503,json:async()=>({error:'provider_logout_unavailable'})})
  assert.deepEqual(calls.find(call=>call[0]==='replace'),['replace','/login?error=provider_logout_unavailable'])
  assert.equal(calls.some(call=>call[0]==='assign'),false)
})

test('proxy authentication failure during logout routes to the sanitized proxy_auth_failed login message',async()=>{
  const calls=await runWithBrowser({ok:false,status:503,json:async()=>({error:'proxy_auth_failed'})})
  assert.deepEqual(calls.find(call=>call[0]==='replace'),['replace','/login?error=proxy_auth_failed'])
  assert.equal(calls.some(call=>call[0]==='assign'),false)
})

test('untrusted or insecure response destinations are never navigated to',async()=>{
  const calls=await runWithBrowser({ok:true,json:async()=>({logoutUrl:'javascript:alert(1)'})})
  assert.deepEqual(calls.find(call=>call[0]==='replace'),['replace','/login?error=provider_logout_unavailable'])
  assert.equal(calls.some(call=>call[0]==='assign'),false)
})

test('logout preserves the restrictive same-origin form action policy',()=>{
  const policy=contentSecurityPolicy(false)
  assert.match(policy,/form-action 'self'/)
  assert.doesNotMatch(policy,/form-action[^;]*https?:/)
})
