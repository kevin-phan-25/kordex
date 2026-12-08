import assert from 'node:assert/strict'
import {test} from 'node:test'
import {submitLogoutAsDocumentNavigation} from '../src/lib/logout-navigation.ts'

test('logout uses native document form submission on the next frame',()=>{
  const originalWindow=globalThis.window
  const originalForm=globalThis.HTMLFormElement
  let nextFrame
  const submissions=[]
  class FormFixture{submit(){submissions.push(this)}}
  try{
    globalThis.window={requestAnimationFrame(callback){nextFrame=callback;return 1}}
    globalThis.HTMLFormElement=FormFixture
    const form=new FormFixture()
    submitLogoutAsDocumentNavigation(form)
    assert.equal(submissions.length,0)
    assert.equal(typeof nextFrame,'function')
    nextFrame(0)
    assert.deepEqual(submissions,[form])
  }finally{
    if(originalWindow===undefined)delete globalThis.window
    else globalThis.window=originalWindow
    if(originalForm===undefined)delete globalThis.HTMLFormElement
    else globalThis.HTMLFormElement=originalForm
  }
})
