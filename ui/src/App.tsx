import React, { useState } from 'react'
import './App.css'

function App() {
  const [repoUrl, setRepoUrl] = useState('')
  const [branch, setBranch] = useState('main')
  const [prId, setPrId] = useState<string>('')
  const [patToken, setPatToken] = useState('')
  const [scanId, setScanId] = useState<string | null>(null)
  const [status, setStatus] = useState<any | null>(null)
  const [loading, setLoading] = useState(false)
  const [polling, setPolling] = useState(false)
  const [scanMode, setScanMode] = useState<'agentic' | 'pattern'>('agentic')
  const [reportTab, setReportTab] = useState<'overview' | 'findings' | 'tests' | 'raw'>('overview')
  const [findingsTab, setFindingsTab] = useState<string>('all')
  const [severityTab, setSeverityTab] = useState<string>('all')
  const [fixIdeaLoading, setFixIdeaLoading] = useState<Record<string, boolean>>({})
  const [fixIdeas, setFixIdeas] = useState<Record<string, any>>({})
  const [testDrafts, setTestDrafts] = useState<Record<string, string>>({})

  const result = status?.result || null
  const summary = result?.summary || {}
  const findings = (result?.findings as any[]) || []
  const ai = result?.ai_analysis
  const overallScore = result?.overall_score
  const deploymentDecision = result?.deployment_decision || ai?.pipeline_gate
  const scorecard = result?.agent_scorecard || {}
  const testSuggestions = Array.isArray(result?.test_suggestions)
    ? result.test_suggestions
    : Array.isArray(result?.test_suggestions?.test_suggestions)
    ? result.test_suggestions.test_suggestions
    : []

  const severityOrder = ['critical', 'high', 'medium', 'low', 'informational']

  const normalizeSeverity = (value: any) => {
    const raw = String(value || 'low').toLowerCase()
    if (severityOrder.includes(raw)) return raw
    if (raw === 'info') return 'informational'
    return 'low'
  }

  const findingBucket = (f: any) =>
    f.component || f.scan_type || f.tool || f.category || 'other'

  const findingBuckets = Array.from(
    new Set(findings.map((f) => findingBucket(f)))
  )

  const computedSeverityCounts = findings.reduce((acc: Record<string, number>, f: any) => {
    const sev = normalizeSeverity(f.severity)
    acc[sev] = (acc[sev] || 0) + 1
    return acc
  }, {})

  const summarySeverityTotal = severityOrder.reduce(
    (total, sev) => total + Number(summary?.[sev] ?? 0),
    0
  )
  const computedSeverityTotal = severityOrder.reduce(
    (total, sev) => total + Number(computedSeverityCounts?.[sev] ?? 0),
    0
  )
  const useComputedSeverity = computedSeverityTotal > 0 && summarySeverityTotal === 0
  const severityCounts = severityOrder.reduce((acc: Record<string, number>, sev) => {
    acc[sev] = useComputedSeverity
      ? Number(computedSeverityCounts?.[sev] ?? 0)
      : Number(summary?.[sev] ?? 0)
    return acc
  }, {})

  const findingsByComponent =
    findingsTab === 'all'
      ? findings
      : findings.filter((f) => findingBucket(f) === findingsTab)

  const visibleFindings =
    severityTab === 'all'
      ? findingsByComponent
      : findingsByComponent.filter((f) => normalizeSeverity(f.severity) === severityTab)

  async function startScan(e: React.FormEvent) {
    e.preventDefault()
    setLoading(true)
    setStatus(null)
    setScanId(null)
    try {
      const body: any = {
        repo_url: repoUrl,
        branch: branch || 'main',
        scan_types: ['sast', 'secrets', 'iac', 'compliance'],
      }
      if (prId) {
        const parsed = Number(prId)
        if (!Number.isNaN(parsed)) {
          body.pr_id = parsed
        }
      }
      if (patToken) {
        body.pat_token = patToken
      }
      const endpoint =
        scanMode === 'agentic'
          ? '/api/scan/agentic'
          : '/api/scan'
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      if (!res.ok) {
        throw new Error(`Start scan failed: ${res.status}`)
      }
      const data = await res.json()
      setScanId(data.scan_id)
      setStatus({ status: data.status, progress: 0 })
      if (data.scan_id) {
        pollStatus(data.scan_id)
      }
    } catch (err) {
      console.error(err)
      setStatus({ status: 'error', message: String(err) })
    } finally {
      setLoading(false)
    }
  }

  async function pollStatus(id: string) {
    setPolling(true)
    try {
      let done = false
      while (!done) {
        const res = await fetch(`/api/scan/${id}/status`)
        if (!res.ok) {
          throw new Error(`Status failed: ${res.status}`)
        }
        const data = await res.json()
        setStatus(data)
        if (data.status === 'completed' || data.status === 'failed') {
          done = true
          break
        }
        await new Promise((resolve) => setTimeout(resolve, 2000))
      }
    } catch (err) {
      console.error(err)
      setStatus((prev: any) => ({
        ...(prev || {}),
        status: 'error',
        message: String(err),
      }))
    } finally {
      setPolling(false)
    }
  }

  const findingKey = (f: any) =>
    `${f.file || f.path || 'unknown'}:${f.line || f.start_line || 0}:${f.message || f.title || 'finding'}`

  async function generateFixIdeaForFinding(f: any) {
    const key = findingKey(f)
    setFixIdeaLoading((prev) => ({ ...prev, [key]: true }))
    try {
      const filePath = f.file || f.path || ''
      const relatedFindings = findings
        .filter((x: any) => (x.file || x.path || '') === filePath)
        .slice(0, 5)
      const res = await fetch('/api/fix-idea', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          repo_name: result?.repo_name || repoUrl || 'repository',
          finding: f,
          code_context: f.code_snippet || f.snippet || f.context || '',
          repo_url: repoUrl,
          branch: branch || 'main',
          pat_token: patToken || undefined,
          related_findings: relatedFindings,
        }),
      })
      if (!res.ok) throw new Error(`Fix idea failed: ${res.status}`)
      const data = await res.json()
      const idea = data.idea
      if (idea?.id) {
        setFixIdeas((prev) => ({ ...prev, [idea.id]: idea }))
      }
    } catch (e) {
      console.error(e)
    } finally {
      setFixIdeaLoading((prev) => ({ ...prev, [key]: false }))
    }
  }

  function generateTestDraft(item: any, idx: number) {
    const key = `${item?.file || 'unknown'}:${item?.function || item?.name || idx}`
    const fnName =
      item?.function ||
      item?.name ||
      ((item?.message || '').match(/'([a-zA-Z_][a-zA-Z0-9_]*)'/)?.[1] ?? 'target_function')
    const sourceFile = item?.file || 'src/module.py'
    const draft = `import pytest

from ${sourceFile.replace('.py', '').replaceAll('/', '.').replaceAll('\\\\', '.')} import ${fnName}


def test_${fnName}_success():
    # Arrange
    # TODO: prepare valid inputs

    # Act
    result = ${fnName}(...)  # TODO: replace ...

    # Assert
    assert result is not None


def test_${fnName}_edge_cases():
    # TODO: add edge-case assertions
    with pytest.raises(Exception):
        ${fnName}(None)
`
    setTestDrafts((prev) => ({ ...prev, [key]: draft }))
  }

  return (
    <div className="app">
      <header className="header">
        <div className="header-title">
          <span style={{ fontSize: '1.4rem' }}>🛡️</span>
          <div>
            <div style={{ fontSize: '1.05rem', fontWeight: 600 }}>IntelliGuard 360</div>
            <div style={{ fontSize: '0.8rem', color: '#9ca3af' }}>Multi-agent security scanner</div>
          </div>
        </div>
        <div className="badge">
          <span style={{ fontSize: '0.8rem' }}>●</span>
          Agentic workflow online
        </div>
      </header>

      <main className="content">
        <div className="layout">
          <aside className="sidebar">
            <section className="card">
              <h2>Scan configuration</h2>
              <form onSubmit={startScan} className="form">
                <label>
                  Scan mode
                  <div className="tabs-row">
                    <button
                      type="button"
                      className={`tab ${scanMode === 'agentic' ? 'active' : ''}`}
                      onClick={() => setScanMode('agentic')}
                    >
                      Agentic
                    </button>
                    <button
                      type="button"
                      className={`tab ${scanMode === 'pattern' ? 'active' : ''}`}
                      onClick={() => setScanMode('pattern')}
                    >
                      Pattern (Direct)
                    </button>
                  </div>
                </label>
                <label>
                  ADO repo URL
                  <input
                    type="text"
                    value={repoUrl}
                    onChange={(e) => setRepoUrl(e.target.value)}
                    placeholder="https://dev.azure.com/org/project/_git/repo"
                    required
                  />
                </label>
                <label>
                  Branch
                  <input
                    type="text"
                    value={branch}
                    onChange={(e) => setBranch(e.target.value)}
                  />
                </label>
                <label>
                  PR ID (optional)
                  <input
                    type="text"
                    value={prId}
                    onChange={(e) => setPrId(e.target.value)}
                  />
                </label>
                <label>
                  ADO PAT (optional, overrides env)
                  <input
                    type="password"
                    value={patToken}
                    onChange={(e) => setPatToken(e.target.value)}
                  />
                </label>
                <button type="submit" disabled={loading || !repoUrl}>
                  {loading
                    ? 'Starting scan…'
                    : scanMode === 'agentic'
                    ? 'Start agentic scan'
                    : 'Start pattern scan'}
                </button>
              </form>
              {scanId && (
                <p className="meta">
                  Scan ID: <code>{scanId}</code>
                  {polling && <span> (polling…)</span>}
                </p>
              )}
            </section>

            <section className="card">
              <h2>Agent status</h2>
              {!status && <p style={{ fontSize: '0.8rem' }}>Waiting for first run.</p>}
              {status && (
                <div style={{ fontSize: '0.8rem' }}>
                  <p>
                    <strong>Status:</strong> {status.status}
                    {typeof status.progress === 'number' && ` · ${status.progress}%`}
                  </p>
                  <p>
                    <strong>Mode:</strong>{' '}
                    {scanMode === 'agentic'
                      ? 'Agentic'
                      : 'Pattern (Direct)'}
                  </p>
                  {status.message && <p>{status.message}</p>}
                  {result && (
                    <p style={{ marginTop: '0.35rem', color: '#9ca3af' }}>
                      {result.repo_name} · {result.branch} · {result.files_scanned} files
                    </p>
                  )}
                </div>
              )}
            </section>
          </aside>

          <section className="main-panel">
            <section className="card">
              <h2>Security report workspace</h2>
              <div className="tabs-row">
                {[
                  ['overview', 'Overview'],
                  ['findings', 'Findings'],
                  ['tests', 'Tests'],
                  ['raw', 'Raw payload'],
                ].map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    className={`tab ${reportTab === key ? 'active' : ''}`}
                    onClick={() => setReportTab(key as any)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </section>

            {reportTab === 'overview' && (
            <section className="card">
              <h2>Scoring & posture</h2>
              {result ? (
                <>
                  {(typeof overallScore === 'number' || deploymentDecision) && (
                    <div className="kpi-row">
                      {typeof overallScore === 'number' && (
                        <div className="kpi">
                          <div className="kpi-label">Overall weighted score</div>
                          <div className="kpi-value">{overallScore}</div>
                        </div>
                      )}
                      {deploymentDecision && (
                        <div className="kpi">
                          <div className="kpi-label">Deployment decision</div>
                          <div className="kpi-value">
                            <span className={`pill ${String(deploymentDecision).toLowerCase()}`}>
                              {String(deploymentDecision).toUpperCase()}
                            </span>
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  <div className="kpi-row">
                    <div className="kpi">
                      <div className="kpi-label">Risk score</div>
                      <div className="kpi-value">{result.risk_score ?? 0}</div>
                    </div>
                    <div className="kpi">
                      <div className="kpi-label">Risk level</div>
                      <div className="kpi-value">
                        <span className={`pill ${result.risk_level}`}>
                          {String(result.risk_level || 'unknown').toUpperCase()}
                        </span>
                      </div>
                    </div>
                    <div className="kpi">
                      <div className="kpi-label">Total findings</div>
                      <div className="kpi-value">
                        {(summary.total_findings ??
                          (summarySeverityTotal || findings.length))}
                      </div>
                    </div>
                    <div className="kpi">
                      <div className="kpi-label">Scanned files</div>
                      <div className="kpi-value">{result.files_scanned ?? 0}</div>
                    </div>
                  </div>
                  <div className="tags-row">
                    {severityOrder.map((sev) => {
                      const value = severityCounts[sev] ?? 0
                      return (
                        <span key={sev} className="tag">
                          {sev}: {value}
                        </span>
                      )
                    })}
                  </div>

                  {Object.keys(scorecard).length > 0 && (
                    <div style={{ marginTop: '0.7rem' }}>
                      <div style={{ fontSize: '0.8rem', fontWeight: 500, marginBottom: '0.25rem' }}>
                        Agent scores & weighted contributions
                      </div>
                      <div className="agent-grid">
                        {Object.entries(scorecard).map(([agentName, data]: [string, any]) => {
                          const score = Number(data?.score ?? 0)
                          const weight = Number(data?.weight_percent ?? 0)
                          const contribution = Number(data?.weighted_contribution ?? 0).toFixed(1)
                          return (
                            <div className="agent-card" key={agentName}>
                              <div className="agent-card-title">{agentName.replaceAll('_', ' ').toUpperCase()}</div>
                              <div className="agent-card-row">
                                <span>Score</span>
                                <strong>{score}</strong>
                              </div>
                              <div className="agent-card-row">
                                <span>Weight</span>
                                <strong>{weight}%</strong>
                              </div>
                              <div className="agent-card-row">
                                <span>Contribution</span>
                                <strong>{contribution}</strong>
                              </div>
                              {typeof data?.analyzed_items === 'number' && (
                                <div className="agent-card-row">
                                  <span>Analyzed items</span>
                                  <strong>{data.analyzed_items}</strong>
                                </div>
                              )}
                              {data?.rationale && (
                                <div className="list-item-body" style={{ marginTop: '0.25rem' }}>
                                  {String(data.rationale)}
                                </div>
                              )}
                            </div>
                          )
                        })}
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <p style={{ fontSize: '0.8rem' }}>Run a scan to see scoring and posture.</p>
              )}
            </section>
            )}

            {reportTab === 'tests' && (
            <section className="card">
              <h2>Tests</h2>
              {!result && <p style={{ fontSize: '0.8rem' }}>Run a scan to view test suggestions.</p>}
              {result && testSuggestions.length === 0 && (
                <p style={{ fontSize: '0.8rem' }}>
                  No test suggestions were produced in this run.
                </p>
              )}
              {testSuggestions.length > 0 && (
                <div className="findings-list">
                  {testSuggestions.map((t: any, idx: number) => {
                    const key = `${t?.file || 'unknown'}:${t?.function || t?.name || idx}`
                    return (
                      <div key={key} className="finding-card">
                        <div className="finding-header">
                          <span className="list-item-title">
                            {t.message || t.name || t.function || `Test Suggestion ${idx + 1}`}
                          </span>
                          <button
                            type="button"
                            className="tab"
                            onClick={() => generateTestDraft(t, idx)}
                          >
                            Generate test draft
                          </button>
                        </div>
                        <div className="finding-file">{t.file || 'unknown file'}</div>
                        {t.suggestion && <div className="list-item-body">{t.suggestion}</div>}
                        {Array.isArray(t.test_cases) && t.test_cases.length > 0 && (
                          <div className="list-item-body">Suggested cases: {t.test_cases.join(', ')}</div>
                        )}
                        {testDrafts[key] && (
                          <pre className="code-snippet">{testDrafts[key]}</pre>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </section>
            )}

            {reportTab === 'findings' && (
            <section className="card">
              <h2>Findings</h2>
              {!result && <p style={{ fontSize: '0.8rem' }}>No data yet.</p>}
              {result && findings.length === 0 && (
                <p style={{ fontSize: '0.8rem' }}>No findings returned for this run.</p>
              )}
              {findings.length > 0 && (
                <>
                  <div className="tabs-row">
                    <button
                      type="button"
                      className={`tab ${findingsTab === 'all' ? 'active' : ''}`}
                      onClick={() => {
                        setFindingsTab('all')
                        setSeverityTab('all')
                      }}
                    >
                      All ({findings.length})
                    </button>
                    {findingBuckets.map((bucket) => (
                      <button
                        key={bucket}
                        type="button"
                        className={`tab ${findingsTab === bucket ? 'active' : ''}`}
                        onClick={() => {
                          setFindingsTab(bucket)
                          setSeverityTab('all')
                        }}
                      >
                        {String(bucket).toUpperCase()}
                      </button>
                    ))}
                  </div>
                  <div className="tabs-row">
                    <button
                      type="button"
                      className={`tab ${severityTab === 'all' ? 'active' : ''}`}
                      onClick={() => setSeverityTab('all')}
                    >
                      All severities ({findingsByComponent.length})
                    </button>
                    {severityOrder.map((sev) => {
                      const count = findingsByComponent.filter(
                        (f) => normalizeSeverity(f.severity) === sev
                      ).length
                      return (
                        <button
                          key={sev}
                          type="button"
                          className={`tab ${severityTab === sev ? 'active' : ''}`}
                          onClick={() => setSeverityTab(sev)}
                        >
                          {sev.toUpperCase()} ({count})
                        </button>
                      )
                    })}
                  </div>
                  <div className="findings-list">
                    {visibleFindings.map((f: any, idx: number) => {
                      const path = f.file || f.path || f.location || ''
                      const line =
                        typeof f.line === 'number'
                          ? f.line
                          : typeof f.start_line === 'number'
                          ? f.start_line
                          : undefined
                      const snippet =
                        f.code_snippet || f.snippet || f.context || f.evidence
                      const solution =
                        f.fix ||
                        f.fix_suggestion ||
                        f.remediation ||
                        f.recommendation
                      const idea = fixIdeas[findingKey(f)]

                      return (
                        <div key={idx} className="finding-card">
                          <div className="finding-header">
                            <span className="list-item-title">
                              {f.message || f.title || 'Finding'}
                            </span>
                            <div className="finding-actions">
                              <span className={`pill ${f.severity || 'low'}`}>
                                {normalizeSeverity(f.severity).toUpperCase()}
                              </span>
                              <button
                                type="button"
                                className="tab"
                                onClick={() => generateFixIdeaForFinding(f)}
                                disabled={fixIdeaLoading[findingKey(f)]}
                              >
                                {fixIdeaLoading[findingKey(f)] ? 'Generating…' : 'AI Fix'}
                              </button>
                            </div>
                          </div>
                          <div className="finding-file">
                            {path && (
                              <>
                                {path}
                                {line ? `:${line}` : ''}
                              </>
                            )}
                          </div>
                          <div className="finding-meta">
                            {f.rule_id && <span>Rule: {f.rule_id}</span>}
                            {f.tool && <span>Tool: {f.tool}</span>}
                            {findingBucket(f) && (
                              <span>Component: {String(findingBucket(f)).toUpperCase()}</span>
                            )}
                          </div>
                          {snippet && (
                            <pre className="code-snippet">
                              {typeof snippet === 'string'
                                ? snippet
                                : JSON.stringify(snippet, null, 2)}
                            </pre>
                          )}
                          {solution && (
                            <div className="finding-solution">
                              <div className="list-item-title">Suggested fix</div>
                              <div className="list-item-body">
                                {typeof solution === 'string'
                                  ? solution
                                  : JSON.stringify(solution, null, 2)}
                              </div>
                            </div>
                          )}
                          {idea && (
                            <div className="finding-solution">
                              <div className="list-item-title">AI fix idea ({idea.priority})</div>
                              <div className="finding-meta">
                                {idea.generation_source && (
                                  <span>Source: {String(idea.generation_source).replaceAll('_', ' ')}</span>
                                )}
                                {typeof idea.quality_score === 'number' && (
                                  <span>Quality: {idea.quality_score}/100</span>
                                )}
                                {idea.confidence && (
                                  <span>Confidence: {String(idea.confidence).toUpperCase()}</span>
                                )}
                              </div>
                              <div className="list-item-body">{idea.suggested_fix}</div>
                              <div className="list-item-body">{idea.reasoning}</div>
                              {Array.isArray(idea.fix_steps) && idea.fix_steps.length > 0 && (
                                <div className="list-item-body">
                                  Steps: {idea.fix_steps.join(' | ')}
                                </div>
                              )}
                              {(idea.before_example || idea.after_example) && (
                                <pre className="code-snippet">
                                  {`Before:\n${idea.before_example || '(current code snippet unavailable)'}\n\nAfter:\n${idea.after_example || '(apply fix based on steps above)'}`}
                                </pre>
                              )}
                            </div>
                          )}
                        </div>
                      )
                    })}
                  </div>
                </>
              )}
            </section>
            )}

            {reportTab === 'raw' && (
            <section className="card">
              <h2>Raw agent payload</h2>
              {!status && <p style={{ fontSize: '0.8rem' }}>Run a scan to inspect raw JSON.</p>}
              {status && (
                <pre className="result">
                  {JSON.stringify(status, null, 2)}
                </pre>
              )}
            </section>
            )}
          </section>
        </div>
      </main>
    </div>
  )
}

export default App
