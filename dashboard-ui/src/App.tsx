import { useCallback, useEffect, useMemo, useState } from 'react'
import './App.css'

type Analysis = {
  events_analyzed: number
  matched_events: number
  activity_categories: string[]
  skill_estimate: string
  intent_assessment: string
  confidence: string
  indicator_count: number
}

type DashboardEvent = {
  id: number
  timestamp?: string
  event_type: string
  summary: string
  status?: string
  mode?: string
  analysis?: Analysis
}

type DashboardStatus = {
  service: string
  config_valid: boolean
  lab_enabled: boolean
  event_source: string
  network_mode: string
  live_attacker_capture: boolean
}

const API_BASE = '/api'
const MAX_EVENTS = 200

function formatTime(value?: string) {
  if (!value) return 'Time unavailable'
  const date = new Date(value)
  return Number.isNaN(date.getTime())
    ? value
    : date.toLocaleString()
}

function titleCase(value: string) {
  return value.replaceAll('_', ' ').replace(/\b\w/g, (letter) => letter.toUpperCase())
}

function App() {
  const [events, setEvents] = useState<DashboardEvent[]>([])
  const [status, setStatus] = useState<DashboardStatus | null>(null)
  const [connection, setConnection] = useState<'connecting' | 'connected' | 'disconnected'>('connecting')
  const [error, setError] = useState('')
  const [demoBusy, setDemoBusy] = useState<'safety' | 'behavior' | null>(null)
  const [demoFeedback, setDemoFeedback] = useState('')
  const [demoError, setDemoError] = useState('')

  const refreshEvents = useCallback(async () => {
    const response = await fetch(`${API_BASE}/events?limit=100`)
    if (!response.ok) throw new Error('Unable to refresh dashboard events')
    const data: { events: DashboardEvent[] } = await response.json()
    setEvents(
      [...(data.events ?? [])]
        .filter((event) => typeof event.id === 'number')
        .sort((a, b) => b.id - a.id)
        .slice(0, MAX_EVENTS),
    )
  }, [])

  const runDemo = useCallback(async (kind: 'safety' | 'behavior') => {
    if (demoBusy) return

    const endpoint = kind === 'safety'
      ? `${API_BASE}/demo/safety-denial`
      : `${API_BASE}/demo/behavioral-analysis`

    setDemoBusy(kind)
    setDemoFeedback('')
    setDemoError('')

    try {
      const response = await fetch(endpoint, { method: 'POST' })
      const result = await response.json().catch(() => ({})) as { detail?: string }
      if (!response.ok) {
        throw new Error(result.detail ?? 'The demo request failed')
      }

      await refreshEvents()
      setDemoFeedback(
        kind === 'safety'
          ? 'Safety-denial demo recorded. The event stream has been refreshed.'
          : 'Behavioral-analysis demo recorded. Synthetic activity was analyzed; no commands were executed.',
      )
    } catch (err) {
      setDemoError(err instanceof Error ? err.message : 'Unable to run the demo')
    } finally {
      setDemoBusy(null)
    }
  }, [demoBusy, refreshEvents])

  const addEvent = useCallback((incoming: DashboardEvent) => {
    if (!incoming || typeof incoming.id !== 'number') return
    setEvents((current) => {
      if (current.some((event) => event.id === incoming.id)) return current
      return [incoming, ...current].sort((a, b) => b.id - a.id).slice(0, MAX_EVENTS)
    })
  }, [])

  useEffect(() => {
    let active = true

    const loadInitialData = async () => {
      try {
        const [statusResponse, eventsResponse] = await Promise.all([
          fetch(`${API_BASE}/status`),
          fetch(`${API_BASE}/events?limit=100`),
        ])
        if (!statusResponse.ok || !eventsResponse.ok) {
          throw new Error('Dashboard API returned an unsuccessful response')
        }

        const statusData: DashboardStatus = await statusResponse.json()
        const eventsData: { events: DashboardEvent[] } = await eventsResponse.json()

        if (active) {
          setStatus(statusData)
          setEvents(
            [...(eventsData.events ?? [])]
              .filter((event) => typeof event.id === 'number')
              .sort((a, b) => b.id - a.id)
              .slice(0, MAX_EVENTS),
          )
          setError('')
        }
      } catch {
        if (active) setError('Unable to load dashboard data. Check that the PhantomNet API is running on port 8000.')
      }
    }

    void loadInitialData()
    return () => {
      active = false
    }
  }, [])

  useEffect(() => {
    let socket: WebSocket | null = null
    let retryTimer: number | undefined
    let stopped = false

    const connect = () => {
      if (stopped) return

      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
      socket = new WebSocket(`${protocol}//${window.location.host}/ws/events`)
      setConnection('connecting')

      socket.onopen = () => {
        setConnection('connected')
        setError('')
      }

      socket.onmessage = (message) => {
        try {
          const event = JSON.parse(message.data) as DashboardEvent
          addEvent(event)
        } catch {
          // Ignore malformed messages; the backend remains the source of truth.
        }
      }

      socket.onerror = () => socket?.close()

      socket.onclose = () => {
        if (stopped) return
        setConnection('disconnected')
        retryTimer = window.setTimeout(connect, 2500)
      }
    }

    connect()

    return () => {
      stopped = true
      if (retryTimer !== undefined) window.clearTimeout(retryTimer)
      socket?.close()
    }
  }, [addEvent])

  const behavioralEvents = useMemo(
    () => events.filter((event) => event.event_type === 'behavioral_analysis' && event.analysis),
    [events],
  )
  const latestAnalysis = behavioralEvents[0]?.analysis

  const eventCounts = useMemo(() => {
    return events.reduce(
      (counts, event) => {
        counts.total += 1
        if (event.event_type === 'network_detection_alert') counts.alerts += 1
        if (event.event_type === 'sandbox_routing_decision') counts.routing += 1
        if (event.event_type === 'behavioral_analysis') counts.analysis += 1
        return counts
      },
      { total: 0, alerts: 0, routing: 0, analysis: 0 },
    )
  }, [events])

  return (
    <main className="dashboard-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-mark">P</div>
          <div>
            <p className="eyebrow">GENERATIVE CYBER-DECEPTION</p>
            <h1>PhantomNet</h1>
          </div>
        </div>
        <div className="topbar-right">
          <span className={`connection-pill ${connection}`}>
            <span className="status-dot" />
            {connection === 'connected' ? 'Live stream connected' : connection === 'connecting' ? 'Connecting' : 'Stream disconnected'}
          </span>
          <span className="environment-tag">LOCAL LAB</span>
        </div>
      </header>

      <section className="intro">
        <div>
          <p className="eyebrow">SECURITY OPERATIONS CENTER</p>
          <h2>Operational overview</h2>
          <p className="intro-copy">Monitor synthetic activity, deception events, and behavioral assessments.</p>
        </div>
        <div className="mode-banner">
          <span className="mode-icon">◇</span>
          <div>
            <strong>Simulation only</strong>
            <span>No live attacker capture or traffic redirection</span>
          </div>
        </div>
      </section>

      <section className="demo-controls" aria-label="Safe demonstration controls">
        <div className="demo-controls-copy">
          <p className="eyebrow">LOCAL DEMONSTRATIONS</p>
          <strong>Generate auditable demo activity</strong>
          <span>Fixed synthetic scenarios · lab mode must remain disabled</span>
        </div>
        <div className="demo-buttons">
          <button
            type="button"
            className="demo-button secondary"
            onClick={() => void runDemo('safety')}
            disabled={demoBusy !== null}
          >
            {demoBusy === 'safety' ? 'Recording denial…' : 'Run safety-denial demo'}
          </button>
          <button
            type="button"
            className="demo-button primary"
            onClick={() => void runDemo('behavior')}
            disabled={demoBusy !== null}
          >
            {demoBusy === 'behavior' ? 'Analyzing synthetic activity…' : 'Run behavioral-analysis demo'}
          </button>
        </div>
      </section>
      {demoFeedback && <div className="demo-feedback" role="status">{demoFeedback}</div>}
      {demoError && <div className="error-banner" role="alert">Demo failed: {demoError}</div>}

      {error && <div className="error-banner" role="alert">{error}</div>}

      <section className="metric-grid" aria-label="Operational metrics">
        <article className="metric-card">
          <span className="metric-label">Events received</span>
          <strong>{eventCounts.total}</strong>
          <span className="metric-foot">Visible in current event buffer</span>
        </article>
        <article className="metric-card">
          <span className="metric-label">Detection alerts</span>
          <strong>{eventCounts.alerts}</strong>
          <span className="metric-foot">Network detection events</span>
        </article>
        <article className="metric-card">
          <span className="metric-label">Routing candidates</span>
          <strong>{eventCounts.routing}</strong>
          <span className="metric-foot">Simulation-only decisions</span>
        </article>
        <article className="metric-card">
          <span className="metric-label">Behavioral analyses</span>
          <strong>{eventCounts.analysis}</strong>
          <span className="metric-foot">Redacted analysis events</span>
        </article>
      </section>

      <section className="content-grid">
        <article className="panel analysis-panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">WEEK 4 · BEHAVIORAL ANALYSIS</p>
              <h3>Activity assessment</h3>
            </div>
            <span className="panel-index">01</span>
          </div>

          {latestAnalysis ? (
            <>
              <div className="assessment-grid">
                <div className="assessment-tile">
                  <span className="metric-label">Skill estimate</span>
                  <strong className={`skill-value ${latestAnalysis.skill_estimate}`}>
                    {titleCase(latestAnalysis.skill_estimate)}
                  </strong>
                </div>
                <div className="assessment-tile">
                  <span className="metric-label">Confidence</span>
                  <strong>{titleCase(latestAnalysis.confidence)}</strong>
                </div>
              </div>

              <div className="assessment-section">
                <span className="section-label">Intent assessment</span>
                <p className="intent-value">{titleCase(latestAnalysis.intent_assessment)}</p>
              </div>

              <div className="assessment-section">
                <span className="section-label">Activity categories</span>
                <div className="tag-list">
                  {latestAnalysis.activity_categories.map((category) => (
                    <span className="category-tag" key={category}>{titleCase(category)}</span>
                  ))}
                  {latestAnalysis.activity_categories.length === 0 && (
                    <span className="muted">No recognized activity categories</span>
                  )}
                </div>
              </div>

              <div className="analysis-stats">
                <div><strong>{latestAnalysis.events_analyzed}</strong><span>Events analyzed</span></div>
                <div><strong>{latestAnalysis.matched_events}</strong><span>Matched events</span></div>
                <div><strong>{latestAnalysis.indicator_count}</strong><span>Indicators</span></div>
              </div>
              <p className="safety-note">Analysis only · No commands executed</p>
              <p className="muted small">Latest assessment: {formatTime(behavioralEvents[0]?.timestamp)}</p>
            </>
          ) : (
            <div className="empty-state">
              <div className="empty-icon">⌁</div>
              <strong>Awaiting behavioral analysis</strong>
              <p>When the analyzer records an assessment, its redacted summary will appear here.</p>
            </div>
          )}
        </article>

        <article className="panel status-panel">
          <div className="panel-heading">
            <div>
              <p className="eyebrow">ENVIRONMENT</p>
              <h3>System status</h3>
            </div>
            <span className="panel-index">02</span>
          </div>
          <div className="status-list">
            <div className="status-row">
              <span>Dashboard API</span>
              <strong className={status ? 'state-good' : 'state-pending'}>{status ? 'Reachable' : 'Checking'}</strong>
            </div>
            <div className="status-row">
              <span>Configuration</span>
              <strong className={status?.config_valid ? 'state-good' : 'state-pending'}>{status ? (status.config_valid ? 'Valid' : 'Invalid') : 'Checking'}</strong>
            </div>
            <div className="status-row">
              <span>Lab mode</span>
              <strong>{status ? (status.lab_enabled ? 'Enabled' : 'Disabled') : 'Checking'}</strong>
            </div>
            <div className="status-row">
              <span>Network operation</span>
              <strong className="state-good">{status?.network_mode === 'simulation_only' ? 'Simulation only' : 'Unknown'}</strong>
            </div>
            <div className="status-row">
              <span>Live attacker capture</span>
              <strong className="state-good">{status?.live_attacker_capture === false ? 'Disabled' : 'Not confirmed'}</strong>
            </div>
          </div>
          <div className="status-foot">
            <span className="status-dot good" />
            <span>Read-only operational view</span>
          </div>
        </article>
      </section>

      <section className="panel event-panel">
        <div className="panel-heading">
          <div>
            <p className="eyebrow">AUDIT EVENT STREAM</p>
            <h3>Recent activity</h3>
          </div>
          <span className="event-count">{events.length} events</span>
        </div>
        {events.length > 0 ? (
          <div className="event-table-wrap">
            <table className="event-table">
              <thead>
                <tr><th>Event</th><th>Summary</th><th>Mode</th><th>Time</th></tr>
              </thead>
              <tbody>
                {events.slice(0, 30).map((event) => (
                  <tr key={event.id}>
                    <td><span className="event-type">{titleCase(event.event_type)}</span></td>
                    <td>{event.summary}</td>
                    <td><span className="mode-chip">{event.mode ? titleCase(event.mode) : '—'}</span></td>
                    <td className="time-cell">{formatTime(event.timestamp)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty-state compact">
            <strong>No events in the current buffer</strong>
            <p>Redacted audit events will appear here as the backend publishes them.</p>
          </div>
        )}
      </section>

      <footer className="footer">
        <span>PHANTOMNET · GENERATIVE CYBER-DECEPTION</span>
        <span>Local lab · Analysis and simulation only</span>
      </footer>
    </main>
  )
}

export default App
