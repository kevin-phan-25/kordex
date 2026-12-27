'use client'

import {useState, type ReactNode} from 'react'

export type ClusterTabId = 'overview' | 'nodes' | 'workloads' | 'operations' | 'capabilities' | 'events' | 'configuration'

export type ClusterTabSpec = {
  id: ClusterTabId
  label: string
  badge?: string | number
  content: ReactNode
}

export function ClusterDetailTabs({
  tabs,
  initialTab = 'overview',
}: {
  tabs: ClusterTabSpec[]
  initialTab?: ClusterTabId
}) {
  const [active, setActive] = useState<ClusterTabId>(initialTab)
  const current = tabs.find(t => t.id === active) ?? tabs[0]

  return (
    <div>
      <div className="tabs" role="tablist" aria-label="Cluster sections">
        {tabs.map(tab => {
          const isSelected = tab.id === current.id
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              id={`tab-${tab.id}`}
              aria-selected={isSelected}
              aria-controls={`panel-${tab.id}`}
              className={`tab ${isSelected ? 'active' : ''}`}
              onClick={() => setActive(tab.id)}
            >
              <span>{tab.label}</span>
              {tab.badge !== undefined && (
                <span className="secondary-cell monospace">{tab.badge}</span>
              )}
            </button>
          )
        })}
      </div>
      <div
        role="tabpanel"
        id={`panel-${current.id}`}
        aria-labelledby={`tab-${current.id}`}
      >
        {current.content}
      </div>
    </div>
  )
}
