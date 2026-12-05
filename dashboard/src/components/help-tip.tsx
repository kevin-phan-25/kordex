'use client'

import {useEffect, useId, useState} from 'react'
import {Info} from 'lucide-react'

/** Small, keyboard and touch accessible explanation for operational terminology. */
export function HelpTip({label,children}:{label:string;children:React.ReactNode}) {
  const [open,setOpen]=useState(false)
  const id=useId()
  useEffect(()=>{
    if(!open)return
    const dismiss=(event:KeyboardEvent)=>{if(event.key==='Escape')setOpen(false)}
    window.addEventListener('keydown',dismiss)
    return()=>window.removeEventListener('keydown',dismiss)
  },[open])
  return <span className="help-tip-wrap" onMouseEnter={()=>setOpen(true)} onMouseLeave={()=>setOpen(false)}>
    <button className="help-tip-trigger" type="button" aria-label={label} aria-describedby={open?id:undefined} aria-expanded={open} onFocus={()=>setOpen(true)} onBlur={()=>setOpen(false)} onClick={()=>setOpen(true)}>
      <Info size={14} aria-hidden="true"/>
    </button>
    {open&&<span className="help-tip-content" id={id} role="tooltip">{children}</span>}
  </span>
}
