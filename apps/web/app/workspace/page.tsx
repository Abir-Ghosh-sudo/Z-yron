"use client";

import { useEffect, useMemo, useState } from "react";

type Tab = "Activity" | "Agents" | "Attack surface" | "Findings" | "Evidence" | "Report";
type Agent = { id: string; name: string; domain: string; role: string };
type AgentConnection = { agent_connection_id: string; display_name: string; protocol: string; status: string; last_seen_at: string; metadata: Record<string,string> };
type AgentTask = { task_id: string; agent_name: string; connection_status: string; objective: string; status: string; attempt: number; max_attempts: number; error_code?: string | null };
type AgentEvent = { event_id: number; event_type: string; message: string; created_at: string; metadata: Record<string,unknown> };
const agents: Agent[] = [
  {id:"01",name:"Commander",domain:"CORE",role:"Coordinates the assessment and enforces policy gates."},
  {id:"02",name:"Planner",domain:"PLANNING",role:"Builds a test plan from the approved scope."},
  {id:"03",name:"Recon",domain:"RECON",role:"Maps approved assets and exposed entry points."},
  {id:"04",name:"Web Security",domain:"WEB",role:"Assesses web application security controls."},
  {id:"05",name:"SQL Injection",domain:"INJECTION",role:"Checks injection risks using controlled validation."},
  {id:"06",name:"API Security",domain:"API",role:"Reviews API routes, schemas and access boundaries."},
  {id:"07",name:"Identity & Access",domain:"IAM",role:"Reviews authentication and authorization boundaries."},
  {id:"08",name:"Business Logic",domain:"LOGIC",role:"Looks for workflow and state-transition weaknesses."},
  {id:"09",name:"Network Security",domain:"NETWORK",role:"Reviews explicitly scoped network exposure."},
  {id:"10",name:"Cloud Security",domain:"CLOUD",role:"Checks cloud posture and configuration risks."},
  {id:"11",name:"Code Audit",domain:"SAST",role:"Reviews source code for security defects."},
  {id:"12",name:"Supply Chain",domain:"SCA",role:"Inspects dependency and package risks."},
  {id:"13",name:"Credential Exposure",domain:"SECRETS",role:"Identifies exposed credentials in approved sources."},
  {id:"14",name:"AI Security",domain:"AI",role:"Assesses LLM and AI application attack surfaces."},
  {id:"15",name:"Vulnerability Intel",domain:"INTEL",role:"Correlates observations with vulnerability intelligence."},
  {id:"16",name:"Evidence Validator",domain:"VERIFY",role:"Independently validates evidence before confirmation."},
  {id:"17",name:"Remediation",domain:"FIX",role:"Produces actionable remediation guidance."},
  {id:"18",name:"Regression",domain:"RETEST",role:"Verifies fixes after an approved retest."},
];
const tabs: Tab[] = ["Activity","Agents","Attack surface","Findings","Evidence","Report"];
function Mark({children}:{children:React.ReactNode}) { return <span className="mark">{children}</span>; }
function Status({children,tone="neutral"}:{children:React.ReactNode;tone?:string}) { return <span className={"status "+tone}><i/>{children}</span>; }
export default function Home() {
  const [tab,setTab] = useState<Tab>("Activity");
  const [modal,setModal] = useState(false);
  const [target,setTarget] = useState("");
  const [name,setName] = useState("");
  const [authorized,setAuthorized] = useState(false);
  const [draft,setDraft] = useState<{name:string;target:string;scopeId:string;scanId:string;status:string}|null>(null);
  const [apiToken,setApiToken] = useState("");
  const [apiBase,setApiBase] = useState("http://localhost:8000");
  const [authorizationRef,setAuthorizationRef] = useState("");
  const [authorizedBy,setAuthorizedBy] = useState("");
  const [validUntil,setValidUntil] = useState(()=>new Date(Date.now()+24*60*60*1000).toISOString().slice(0,16));
  const [submitting,setSubmitting] = useState(false);
  const [apiError,setApiError] = useState("");
  const [agentQuery,setAgentQuery] = useState("");
  const [mobileNav,setMobileNav] = useState(false);
  const [agentConnections,setAgentConnections] = useState<AgentConnection[]>([]);
  const [agentTasks,setAgentTasks] = useState<AgentTask[]>([]);
  const [agentEvents,setAgentEvents] = useState<AgentEvent[]>([]);
  const [selectedTask,setSelectedTask] = useState("");
  const [dashboardError,setDashboardError] = useState("");
  const [retryingTask,setRetryingTask] = useState("");
  const filteredAgents = useMemo(()=>agents.filter(a=>(a.name+" "+a.domain+" "+a.role).toLowerCase().includes(agentQuery.toLowerCase())),[agentQuery]);
  useEffect(() => {
    if (!apiToken.trim()) {
      setAgentConnections([]); setAgentTasks([]); setDashboardError("");
      return;
    }
    let active = true;
    const refresh = async () => {
      try {
        const response = await fetch(apiBase.replace(/\\/$/, "") + "/api/v1/agent-hub/dashboard", {
          headers: { Authorization: "Bearer " + apiToken.trim() }, cache: "no-store",
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Agent dashboard request failed");
        if (active) {
          setAgentConnections(data.connections || []);
          setAgentTasks(data.tasks || []);
          setDashboardError("");
        }
      } catch (error) {
        if (active) setDashboardError(error instanceof Error ? error.message : "Agent dashboard unavailable");
      }
    };
    void refresh();
    const timer = window.setInterval(() => { void refresh(); }, 5000);
    return () => { active = false; window.clearInterval(timer); };
  }, [apiBase, apiToken]);

  useEffect(() => {
    if (!apiToken.trim() || !selectedTask) { setAgentEvents([]); return; }
    let active = true;
    const refresh = async () => {
      try {
        const response = await fetch(
          apiBase.replace(/\\/$/, "") + "/api/v1/agent-hub/tasks/" + selectedTask + "/events",
          { headers: { Authorization: "Bearer " + apiToken.trim() }, cache: "no-store" },
        );
        const data = await response.json();
        if (!response.ok) throw new Error(data.detail || "Task timeline request failed");
        if (active) setAgentEvents(data.events || []);
      } catch (error) {
        if (active) setDashboardError(error instanceof Error ? error.message : "Task timeline unavailable");
      }
    };
    void refresh();
    const timer = window.setInterval(() => { void refresh(); }, 5000);
    return () => { active = false; window.clearInterval(timer); };
  }, [apiBase, apiToken, selectedTask]);

  const retryAgentTask = async (taskId: string) => {
    setRetryingTask(taskId); setDashboardError("");
    try {
      const response = await fetch(apiBase.replace(/\\/$/, "") + "/api/v1/agent-hub/tasks/" + taskId + "/retry", {
        method: "POST", headers: { Authorization: "Bearer " + apiToken.trim() },
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.detail || "Task retry rejected");
      setAgentTasks(current => current.map(task => task.task_id === taskId ? { ...task, status: data.status, error_code: null } : task));
    } catch (error) {
      setDashboardError(error instanceof Error ? error.message : "Task retry failed");
    } finally { setRetryingTask(""); }
  };
  const validTarget = /^https?:\/\/[a-z0-9.-]+(?::[0-9]{1,5})?$/i.test(target.trim());
  const createDraft = async () => {
    if(!validTarget || !authorized || !apiToken.trim() || !authorizationRef.trim() || !authorizedBy.trim() || !validUntil) return;
    setSubmitting(true); setApiError("");
    try {
      const headers = {"Content-Type":"application/json","Authorization":"Bearer "+apiToken.trim()};
      const base = apiBase.replace(/\/$/,"");
      const scopeResponse = await fetch(base+"/api/v1/scopes", {
        method:"POST", headers,
        body:JSON.stringify({
          authorization:{authorization_ref:authorizationRef.trim(),authorized_by:authorizedBy.trim(),confirmed:true,valid_until:new Date(validUntil).toISOString()},
          targets:[{origin:target.trim(),allow_subdomains:false}],
          allowed_test_categories:["passive"],
          request_rate_per_minute:10
        })
      });
      const scopeData = await scopeResponse.json();
      if(!scopeResponse.ok) throw new Error(scopeData.detail || "Could not create authorized scope");
      const scanResponse = await fetch(base+"/api/v1/scans", {
        method:"POST", headers,
        body:JSON.stringify({scope_snapshot_id:scopeData.snapshot_id})
      });
      const scanData = await scanResponse.json();
      if(!scanResponse.ok) throw new Error(scanData.detail || "Scope saved, but assessment could not be queued");
      setDraft({name:name.trim()||"Untitled assessment",target:target.trim(),scopeId:scopeData.snapshot_id,scanId:scanData.scan_id,status:scanData.status});
      setModal(false);setTab("Activity");setTarget("");setName("");setAuthorized(false);
    } catch(error) { setApiError(error instanceof Error?error.message:"API request failed"); }
    finally { setSubmitting(false); }
  };
  return <main className="shell">
    <aside className={"sidebar "+(mobileNav?"show":"")}>
      <button className="brand" onClick={()=>setTab("Activity")}><span className="brand-emblem">Z</span><span><b>Z-YRON</b><small>OMNI CYBERSECURITY</small></span></button>
      <div className="workspace"><span className="workspace-mark">⌘</span><span><b>Security workspace</b><small>Local instance</small></span><span className="workspace-caret">⌄</span></div>
      <button className="new-assessment" onClick={()=>setModal(true)}><span>＋</span> New assessment <kbd>⌘ N</kbd></button>
      <div className="nav-label">WORKSPACE</div>
      <nav>
        <button className="nav-link active" onClick={()=>{setTab("Activity");setMobileNav(false)}}><Mark>◫</Mark> Assessment workspace</button>
        <button className="nav-link" onClick={()=>{setTab("Attack surface");setMobileNav(false)}}><Mark>◎</Mark> Attack surface</button>
        <button className="nav-link" onClick={()=>{setTab("Agents");setMobileNav(false)}}><Mark>⎇</Mark> Agent team <span className="nav-meta">18</span></button>
        <button className="nav-link" onClick={()=>{setTab("Findings");setMobileNav(false)}}><Mark>△</Mark> Findings</button>
        <button className="nav-link" onClick={()=>{setTab("Evidence");setMobileNav(false)}}><Mark>▤</Mark> Evidence</button>
        <button className="nav-link" onClick={()=>{setTab("Report");setMobileNav(false)}}><Mark>↗</Mark> Reports</button>
      </nav>
      <div className="sidebar-bottom">
        <div className="policy-card"><div className="policy-head"><span>◈</span><b>Policy guard</b><Status tone="good">ENABLED</Status></div><p>Scope checks are required before any assessment can execute.</p></div>
        <div className="profile"><span className="avatar">AG</span><span><b>Workspace owner</b><small>Local development</small></span><span className="dots">···</span></div>
      </div>
    </aside>
    {mobileNav&&<button className="scrim" onClick={()=>setMobileNav(false)} aria-label="Close navigation"/>}
    <section className="main">
      <header className="topbar"><div className="crumbs"><button className="menu-toggle" onClick={()=>setMobileNav(true)}>☰</button><span>Z-YRON</span><i>/</i><b>ASSESSMENT WORKSPACE</b></div><div className="top-actions"><span className="instance"><i/> LOCAL INSTANCE</span><span className="avatar small">AG</span></div></header>
      <div className="content">
        <div className="workspace-heading"><div><div className="eyebrow">OMNI SECURITY OPERATIONS <span>/</span> ASSESSMENT</div><h1>{draft?.name || "Assessment workspace"}</h1><p>{draft ? "Assessment record created and queued for the configured scan worker." : "Create an authorized assessment to coordinate the Z-yron specialist agent team."}</p></div><button className="button primary" onClick={()=>setModal(true)}>＋ New assessment</button></div>
        <section className="assessment-bar">
          <div className="assessment-identity"><span className="target-icon">◎</span><div><small>ASSESSMENT TARGET</small><b>{draft?.target || "No target selected"}</b></div></div>
          <div className="assessment-divider"/>
          <div className="assessment-meta"><small>EXECUTION</small><Status tone="warn">NOT STARTED</Status></div>
          <div className="assessment-meta"><small>AUTHORIZATION</small><Status tone={draft?"good":"neutral"}>{draft?"PERSISTED":"REQUIRED"}</Status></div>
          <div className="assessment-meta"><small>RUNTIME</small><Status>NOT CONNECTED</Status></div>
          <button className="quiet-button" onClick={()=>setModal(true)}>Configure scope ↗</button>
        </section>
        <div className="tabs" role="tablist">{tabs.map(t=><button key={t} role="tab" aria-selected={tab===t} className={tab===t?"tab selected":"tab"} onClick={()=>setTab(t)}>{t}{t==="Agents"&&<span>18</span>}</button>)}</div>
        {tab==="Activity"&&<div className="activity-layout">
          <section className="panel execution-panel"><div className="panel-title"><div><div className="eyebrow">ASSESSMENT EXECUTION</div><h2>Run activity</h2></div><Status tone="warn">IDLE</Status></div>
            <div className="run-empty"><div className="empty-orbit"><span>⌁</span><i/></div><h3>{draft?`Assessment ${draft.scanId.slice(0,8)} queued`:"No assessment running"}</h3><p>{draft?`Immutable scope ${draft.scopeId} is persisted. Queue status: ${draft.status}. The scan worker will process supported passive checks; unsupported techniques remain explicitly reported.`:"Create an authorized assessment to persist its scope and add a queued assessment record."}</p><button className="button outline" onClick={()=>setModal(true)}>{draft?"Review assessment scope":"Create an assessment"} <span>→</span></button></div>
            <div className="terminal"><div className="terminal-top"><div><i/><i/><i/></div><span>EXECUTION CONSOLE</span><span className="terminal-state">NO WORKER CONNECTED</span></div><div className="terminal-body"><p><span className="prompt">zyron</span> <span className="terminal-muted">/ workspace</span> <span className="terminal-muted">›</span></p><p className="terminal-muted">Waiting for an authorized assessment run...</p><p><span className="cursor"/> </p></div></div>
          </section>
          <aside className="right-rail">
            <section className="panel"><div className="panel-title"><div><div className="eyebrow">ORCHESTRATION</div><h2>Specialist team</h2></div><button className="quiet-button" onClick={()=>setTab("Agents")}>View all ↗</button></div><div className="agent-preview">{agents.slice(0,7).map((a,i)=><div className="agent-row" key={a.id}><span className="agent-avatar">{a.id}</span><span><b>{a.name}</b><small>{a.domain}</small></span><Status>{i===0?"STANDBY":"REGISTERED"}</Status></div>)}</div><div className="panel-foot">18 specialist profiles · execution not connected</div></section>
            <section className="panel scope-panel"><div className="panel-title"><div><div className="eyebrow">SCOPE & GOVERNANCE</div><h2>Authorization boundary</h2></div><span className="scope-symbol">◈</span></div><div className="scope-line"><span>Target origin</span><b>{draft?.target||"Not configured"}</b></div><div className="scope-line"><span>Scope snapshot</span><b>{draft?draft.scopeId:"Not created"}</b></div><div className="scope-line"><span>Destructive tests</span><b className="safe">Disabled by default</b></div><button className="scope-action" onClick={()=>setModal(true)}>Configure authorization <span>↗</span></button></section>
          </aside>
        </div>}
        {tab==="Agents"&&<div className="activity-layout">
          <section className="panel full-panel">
            <div className="panel-title"><div><div className="eyebrow">LIVE AGENT ORCHESTRATION</div><h2>Connected runtimes</h2><p>Live owner-scoped heartbeats and task state. Refreshes every five seconds while the API token is present.</p></div><Status tone={agentConnections.some(a=>a.status==="active")?"good":"neutral"}>{agentConnections.filter(a=>a.status==="active").length} ONLINE</Status></div>
            {!apiToken.trim()&&<p className="api-error">Enter your API bearer token in New assessment to load the live Agent Hub dashboard.</p>}
            {dashboardError&&<p role="alert" className="api-error">{dashboardError}</p>}
            <div className="agent-grid">{agentConnections.map(connection=><article className="agent-card" key={connection.agent_connection_id}>
              <div className="agent-card-top"><span>{connection.protocol.toUpperCase()} / RUNTIME</span><Status tone={connection.status==="active"?"good":"neutral"}>{connection.status.toUpperCase()}</Status></div>
              <h3>{connection.display_name}</h3><p>{connection.metadata?.provider || connection.metadata?.client_name || "User-managed agent"}</p>
              <div className="agent-card-bottom"><span>LAST HEARTBEAT</span><span>{new Date(connection.last_seen_at).toLocaleTimeString()}</span></div>
            </article>)}</div>
            {apiToken.trim()&&agentConnections.length===0&&!dashboardError&&<p>No agent connections registered for this account yet.</p>}
          </section>
          <section className="panel full-panel">
            <div className="panel-title"><div><div className="eyebrow">DURABLE EXECUTION QUEUE</div><h2>Task activity</h2><p>Choose a task to inspect its append-only lifecycle timeline.</p></div><Status>{agentTasks.length} TASKS</Status></div>
            <div className="agent-grid">{agentTasks.map(task=><article className="agent-card" key={task.task_id}>
              <div className="agent-card-top"><span>{task.agent_name || "Agent"} / TASK</span><Status tone={task.status==="succeeded"?"good":task.status==="failed"?"warn":"neutral"}>{task.status.toUpperCase()}</Status></div>
              <h3>{task.objective}</h3><p>Attempt {task.attempt}/{task.max_attempts} · {task.connection_status}</p>
              {task.error_code&&<p role="alert" className="api-error">{task.error_code}</p>}
              <div className="agent-card-bottom"><button className="quiet-button" onClick={()=>setSelectedTask(task.task_id)}>View timeline ↗</button>{task.status==="failed"&&task.attempt<task.max_attempts&&<button className="quiet-button" disabled={retryingTask===task.task_id} onClick={()=>void retryAgentTask(task.task_id)}>{retryingTask===task.task_id?"Retrying…":"Retry task"}</button>}</div>
            </article>)}</div>
            {selectedTask&&<div className="terminal"><div className="terminal-top"><span>EXECUTION TIMELINE</span><button className="quiet-button" onClick={()=>setSelectedTask("")}>Close</button></div><div className="terminal-body">{agentEvents.map(event=><p key={event.event_id}><span className="prompt">{event.event_type}</span> <span className="terminal-muted">{new Date(event.created_at).toLocaleTimeString()} · {event.message}</span></p>)}{agentEvents.length===0&&<p className="terminal-muted">No timeline events recorded yet.</p>}</div></div>}
          </section>
          <section className="panel full-panel"><div className="panel-title"><div><div className="eyebrow">SPECIALIST PROFILES</div><h2>Capability registry</h2><p>Role definitions are reference profiles, not running workers.</p></div><Status>18 PROFILES</Status></div><input className="search-input" value={agentQuery} onChange={e=>setAgentQuery(e.target.value)} placeholder="Search agents, domains or responsibilities..."/><div className="agent-grid">{filteredAgents.map(a=><article className="agent-card" key={a.id}><div className="agent-card-top"><span>{a.id} / SPECIALIST</span><Status>{a.domain}</Status></div><h3>{a.name}</h3><p>{a.role}</p><div className="agent-card-bottom"><span>PROFILE REGISTERED</span><span>◌ STANDBY</span></div></article>)}</div></section>
        </div>}
        {tab==="Attack surface"&&<section className="panel empty-panel"><span className="large-icon">◎</span><div className="eyebrow">ASSET DISCOVERY</div><h2>No assets in scope</h2><p>Approved domains, API endpoints, repositories and infrastructure assets will appear here after an authorized assessment is created and discovery is connected.</p><button className="button outline" onClick={()=>setModal(true)}>Configure target →</button></section>}
        {tab==="Findings"&&<section className="panel empty-panel"><span className="large-icon">△</span><div className="eyebrow">VULNERABILITY INTELLIGENCE</div><h2>No findings recorded</h2><p>Validated security observations will appear with severity, affected asset, reproducible evidence and remediation guidance. No sample vulnerabilities are presented as real results.</p></section>}
        {tab==="Evidence"&&<section className="panel empty-panel"><span className="large-icon">▤</span><div className="eyebrow">EVIDENCE VAULT</div><h2>Evidence will live here</h2><p>Request and response captures, reproduction steps, validation notes and integrity metadata will be linked to individual findings.</p></section>}
        {tab==="Report"&&<section className="panel empty-panel"><span className="large-icon">↗</span><div className="eyebrow">ASSESSMENT OUTPUT</div><h2>No report generated</h2><p>Technical and executive reports become available after assessment execution, evidence validation and remediation review.</p></section>}
        <footer className="footer"><span>Z-YRON <i>·</i> OMNI AI CYBERSECURITY PLATFORM</span><span>{draft?"API CONNECTED · QUEUED RECORD":"API CONNECTED · PASSIVE SCAN MODE"} <i>·</i> WORKER RUNS IN BACKGROUND</span></footer>
      </div>
    </section>
    {modal&&<div className="modal-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)setModal(false)}}><section className="modal"><div className="modal-head"><div className="eyebrow">NEW ASSESSMENT / AUTHORIZATION</div><button onClick={()=>setModal(false)} aria-label="Close">×</button></div><h2>Define your assessment.</h2><p>Submit an authorization declaration to the API. This creates a persisted scope and queued record only; no scanner or worker is launched.</p><label>ASSESSMENT NAME</label><input value={name} onChange={e=>setName(e.target.value)} placeholder="e.g. Web application security review"/><label>TARGET ORIGIN</label><input value={target} onChange={e=>setTarget(e.target.value)} placeholder="https://app.example.com"/><label>API BASE URL</label><input value={apiBase} onChange={e=>setApiBase(e.target.value)} placeholder="http://localhost:8000"/><label>ACCESS TOKEN</label><input type="password" value={apiToken} onChange={e=>setApiToken(e.target.value)} placeholder="Paste short-lived bearer token (kept in memory only)"/><label>AUTHORIZATION REFERENCE</label><input value={authorizationRef} onChange={e=>setAuthorizationRef(e.target.value)} placeholder="e.g. AUTH-2026-001"/><label>AUTHORIZED BY</label><input value={authorizedBy} onChange={e=>setAuthorizedBy(e.target.value)} placeholder="Name of person granting permission"/><label>AUTHORIZATION VALID UNTIL</label><input type="datetime-local" value={validUntil} onChange={e=>setValidUntil(e.target.value)}/><label className="authorization"><input type="checkbox" checked={authorized} onChange={e=>setAuthorized(e.target.checked)}/><span>I own this target or have explicit written permission to assess it.</span></label><div className="modal-note">◈ <span>Scope creation and queue metadata only. No DNS lookup, target request, agent execution or scan worker is started. Token is not stored.</span></div>{apiError&&<p role="alert" className="api-error">{apiError}</p>}<button className="button primary submit" disabled={!validTarget||!authorized||!apiToken.trim()||!authorizationRef.trim()||!authorizedBy.trim()||submitting} onClick={createDraft}>{submitting?"Creating secure assessment…":"Create scope & queue assessment"} <span>→</span></button></section></div>}
  </main>;
}
