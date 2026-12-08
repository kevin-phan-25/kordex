import assert from 'node:assert/strict'
import {test} from 'node:test'
import {submitLogoutAsDocumentNavigation} from '../src/lib/logout-navigation.ts'

test('logout uses native document form submission on the next frame',()=>{
  const originalWindow=globalThis.window
  const originalForm=globalThis.HTMLFormElement
  let nextFrame
  let fallback
  let fallbackDelay
  const submissions=[]
  const navigation=[]
  class FormFixture{submit(){submissions.push(this)}}
  try{
    globalThis.window={
      location:{pathname:'/overview',replace(path){navigation.push(path)}},
      requestAnimationFrame(callback){nextFrame=callback;return 1},
      setTimeout(callback,delay){fallback=callback;fallbackDelay=delay;return 2},
      clearTimeout(){},
      addEventListener(){},
      removeEventListener(){},
    }
    globalThis.HTMLFormElement=FormFixture
    const form=new FormFixture()
    submitLogoutAsDocumentNavigation(form)
    assert.equal(submissions.length,0)
    assert.equal(typeof nextFrame,'function')
    assert.equal(fallbackDelay,5000)
    nextFrame(0)
    assert.deepEqual(submissions,[form])
    fallback()
    assert.deepEqual(navigation,['/login?error=provider_logout_unavailable'])
  }finally{
    if(originalWindow===undefined)delete globalThis.window
    else globalThis.window=originalWindow
    if(originalForm===undefined)delete globalThis.HTMLFormElement
    else globalThis.HTMLFormElement=originalForm
  }
})

test('logout clears its navigation fallback when the document unloads',()=>{
  const originalWindow=globalThis.window
  const originalForm=globalThis.HTMLFormElement
  let pageHide
  let fallback
  const cleared=[]
  const navigation=[]
  class FormFixture{submit(){}}
  try{
    globalThis.window={
      location:{pathname:'/overview',replace(path){navigation.push(path)}},
      requestAnimationFrame(){return 1},
      setTimeout(callback){fallback=callback;return 17},
      clearTimeout(id){cleared.push(id)},
      addEventListener(name,callback){if(name==='pagehide')pageHide=callback},
      removeEventListener(){},
    }
    globalThis.HTMLFormElement=FormFixture
    submitLogoutAsDocumentNavigation(new FormFixture())
    pageHide()
    fallback()
    assert.deepEqual(cleared,[17])
    assert.deepEqual(navigation,[])
  }finally{
    if(originalWindow===undefined)delete globalThis.window
    else globalThis.window=originalWindow
    if(originalForm===undefined)delete globalThis.HTMLFormElement
    else globalThis.HTMLFormElement=originalForm
  }
})
