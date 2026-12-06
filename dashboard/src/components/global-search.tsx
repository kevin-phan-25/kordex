'use client'

import Link from 'next/link'
import {useEffect,useId,useRef,useState} from 'react'
import {LoaderCircle,Search} from 'lucide-react'

type Result={kind:'Cluster'|'Node'|'Pod'|'Campaign';name:string;context:string;href:string}
type SearchResponse={items:Result[]}

export function GlobalSearch(){
  const id=useId()
  const [query,setQuery]=useState('')
  const [items,setItems]=useState<Result[]>([])
  const [loading,setLoading]=useState(false)
  const [error,setError]=useState('')
  const [open,setOpen]=useState(false)
  const root=useRef<HTMLDivElement>(null)
  useEffect(()=>{
    const term=query.trim()
    if(term.length<2)return
    const controller=new AbortController()
    const timer=setTimeout(async()=>{
      setLoading(true);setError('')
      try{
        const response=await fetch(`/api/kordex/dashboard/search?q=${encodeURIComponent(term)}`,{signal:controller.signal,cache:'no-store'})
        if(!response.ok)throw new Error(response.status===403?'You do not have access to these resources.':'Search is temporarily unavailable.')
        const result=await response.json() as SearchResponse
        setItems(result.items??[])
      }catch(cause){if(!controller.signal.aborted){setItems([]);setError(cause instanceof Error?cause.message:'Search is temporarily unavailable.')}}
      finally{if(!controller.signal.aborted)setLoading(false)}
    },220)
    return()=>{clearTimeout(timer);controller.abort()}
  },[query])
  useEffect(()=>{
    function onKey(event:KeyboardEvent){if(event.key==='Escape'){setOpen(false);(document.activeElement as HTMLElement|null)?.blur?.()}}
    function outside(event:MouseEvent){if(!root.current?.contains(event.target as Node))setOpen(false)}
    window.addEventListener('keydown',onKey);window.addEventListener('mousedown',outside)
    return()=>{window.removeEventListener('keydown',onKey);window.removeEventListener('mousedown',outside)}
  },[])
  return <div className="global-search" ref={root}>
    <label className="global-search-field" htmlFor={`${id}-input`}>
      <Search size={15} aria-hidden="true"/>
      <input id={`${id}-input`} role="combobox" aria-autocomplete="list" aria-haspopup="listbox" value={query} onFocus={()=>setOpen(true)} onChange={event=>{setQuery(event.target.value);setOpen(true)}} onKeyDown={event=>{if(event.key==='Escape')setOpen(false)}} placeholder="Search clusters, nodes, pods…" autoComplete="off" aria-label="Search authorized clusters, nodes, pods and campaigns" aria-expanded={open&&query.trim().length>=2} aria-controls={`${id}-results`} aria-describedby={`${id}-hint`}/>
      {loading&&query.trim().length>=2&&<LoaderCircle size={14} className="search-spinner" aria-label="Searching"/>}
      <span className="search-shortcut" aria-hidden="true">/</span>
    </label>
    <span className="sr-only" id={`${id}-hint`}>Enter at least two characters. Results include authorized clusters, nodes, pods and campaigns. Press Escape to close.</span>
    {open&&query.trim().length>=2&&<div id={`${id}-results`} className="global-search-results" role="listbox" aria-label="Search results">
      {loading&&items.length===0?<div className="global-search-message" role="status">Searching authorized inventory…</div>:error?<div className="global-search-message error" role="alert">{error}</div>:items.length===0?<div className="global-search-message">No matching resources found.</div>:items.map((item,index)=><Link role="option" aria-selected="false" className="global-search-result" key={`${item.kind}:${item.href}:${index}`} href={item.href} onClick={()=>{setOpen(false);setQuery('')}}><span className="global-search-kind">{item.kind}</span><span className="global-search-copy"><strong>{item.name}</strong><small>{item.context}</small></span></Link>)}
      <div className="global-search-foot">Search is scoped to your current organization</div>
    </div>}
  </div>
}
