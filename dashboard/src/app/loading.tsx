export default function Loading() {
  return (
    <div role="status" className="main" style={{margin: 0, padding: '24px clamp(16px, 2.4vw, 30px)', maxWidth: 1520, marginInline: 'auto'}} aria-busy="true" aria-label="Loading console view">
      <div style={{display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 16, marginBottom: 20}}>
        <div style={{display: 'grid', gap: 8}}>
          <div className="skeleton" style={{height: 12, width: 140}} />
          <div className="skeleton" style={{height: 26, width: 260}} />
          <div className="skeleton" style={{height: 14, width: 420, maxWidth: '80vw'}} />
        </div>
        <div className="skeleton" style={{height: 34, width: 132}} />
      </div>
      <div className="metrics-grid">
        {[1, 2, 3, 4].map(i => (
          <div key={i} className="card" style={{padding: 16, display: 'grid', gap: 10}}>
            <div className="skeleton" style={{height: 12, width: 110}} />
            <div className="skeleton" style={{height: 28, width: 76}} />
            <div className="skeleton" style={{height: 11, width: '75%'}} />
          </div>
        ))}
      </div>
      <div className="card" style={{padding: 16, display: 'grid', gap: 12}}>
        <div className="skeleton" style={{height: 16, width: 180}} />
        <div className="skeleton" style={{height: 44, width: '100%'}} />
        <div className="skeleton" style={{height: 44, width: '100%'}} />
        <div className="skeleton" style={{height: 44, width: '100%'}} />
      </div>
    </div>
  )
}
