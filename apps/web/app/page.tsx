"use client";

import { useState } from "react";
import Link from "next/link";

function BrandMark(){return <svg viewBox="0 0 34 34" aria-hidden="true"><path d="M5 3h10v8H5zM19 3h10v8H19zM12 12h10v9H12zM5 22h10v9H5zM19 22h10v9H19z" fill="currentColor"/></svg>}
function Arrow(){return <span aria-hidden="true">↗</span>}
function ProductPreview(){
 return <div className="preview-wrap" aria-label="Illustrative Z-yron product interface">
  <div className="preview-glow"/>
  <div className="product-window">
   <div className="window-top"><div className="window-dots"><i/><i/><i/></div><span>ZYRON / SECURITY OPERATIONS</span><span className="window-live"><i/> PREVIEW</span></div>
   <div className="product-body">
    <aside className="product-rail"><div className="rail-brand"><BrandMark/></div><span className="rail-icon active">⌂</span><span className="rail-icon">△</span><span className="rail-icon">⌕</span><span className="rail-icon">⑂</span><span className="rail-icon">▱</span><span className="rail-icon">◇</span><span className="rail-icon">◎</span></aside>
    <div className="product-main">
     <div className="product-heading"><div><small>ASSESSMENT / API SECURITY</small><b>Production API review</b></div><span className="running-tag"><i/> SAMPLE RUN</span></div>
     <div className="assistant-note"><div className="assistant-icon">✳</div><div><b>Security assessment overview</b><p>Specialist agents map the approved attack surface, validate observations and prepare remediation guidance.</p></div></div>
     <div className="target-card"><div className="target-logo">⬡</div><div><b>api.example.test</b><small>Illustrative target · scope preview</small></div><span className="target-state">IN SCOPE</span></div>
     <div className="preview-label">ILLUSTRATIVE FINDING CARDS</div>
     <div className="finding-card"><span className="severity high"/><div><b>Authentication boundary review</b><small>Evidence validation pending</small></div><span className="finding-arrow">↗</span></div>
     <div className="finding-card"><span className="severity medium"/><div><b>API configuration review</b><small>Awaiting independent validation</small></div><span className="finding-arrow">↗</span></div>
     <div className="finding-card faded"><span className="severity low"/><div><b>Dependency posture review</b><small>Sample workflow only</small></div><span className="finding-arrow">↗</span></div>
     <div className="preview-bottom"><span>18 SPECIALIST PROFILES</span><span>NO LIVE SCAN RUNNING</span></div>
    </div>
   </div>
  </div>
  <div className="preview-caption"><span><i/> PRODUCT INTERFACE PREVIEW</span><span>OMNI AGENT WORKSPACE</span></div>
 </div>
}
export default function Home(){
 const [domain,setDomain]=useState("");
 const [error,setError]=useState("");
 const [authorized,setAuthorized]=useState(false);
 const [showConsent,setShowConsent]=useState(false);
 const [menuOpen,setMenuOpen]=useState(false);
 const valid=/^(https?:\/\/)?([a-z0-9-]+\.)+[a-z]{2,}(:[0-9]{1,5})?(\/[^\s]*)?$/i.test(domain.trim());
 const start=()=>{if(!valid){setError("Enter a valid domain or URL to continue.");return;}setError("");setShowConsent(true)};
 return <main className="landing">
  <div className="line-field field-left"/><div className="line-field field-top"/><div className="line-field field-mid"/><div className="line-field field-bottom"/>
  <header className="site-header">
   <Link href="/" className="site-brand"><span className="brand-icon"><BrandMark/></span><span>Z-yron</span></Link>
   <button className="mobile-nav-toggle" onClick={()=>setMenuOpen(!menuOpen)} aria-label="Toggle menu">☰</button>
   <nav className={menuOpen?"site-nav open":"site-nav"}><a href="#platform" onClick={()=>setMenuOpen(false)}>Platform</a><a href="#capabilities" onClick={()=>setMenuOpen(false)}>Capabilities</a><a href="#enterprise" onClick={()=>setMenuOpen(false)}>Enterprise</a><a href="#open-source" onClick={()=>setMenuOpen(false)}>Open source</a><a href="#docs" onClick={()=>setMenuOpen(false)}>Docs</a></nav>
   <div className="header-actions"><a className="github-link" href="https://github.com/Abir-Ghosh-sudo/Z-yron" target="_blank" rel="noreferrer"><span className="github-mark">◉</span> GitHub <span className="star">★</span></a><a className="demo-link" href="mailto:hello@zyron.security?subject=Z-yron%20Demo">Book a Demo</a><Link href="/workspace" className="header-cta">Get Started <Arrow/></Link></div>
  </header>
  <section className="hero" id="platform">
   <div className="hero-copy"><div className="hero-eyebrow"><span/> OPEN-SOURCE OMNI CYBERSECURITY PLATFORM</div><h1>One AI platform.<br/>Every security layer.</h1><p className="hero-description">Autonomous agents assess your applications, APIs, infrastructure and AI systems — validate real risks, explain the evidence, and help your team fix what matters.</p>
    <form className="domain-form" onSubmit={e=>{e.preventDefault();start()}}><input aria-label="Domain to assess" value={domain} onChange={e=>{setDomain(e.target.value);setError("")}} placeholder="Enter your domain or URL"/><button type="submit">Start testing <Arrow/></button></form>
    {error&&<p className="form-error">{error}</p>}
    <div className="hero-secondary"><Link href="/workspace" className="agent-cta"><span className="agent-spark">✳</span><span className="agent-cube">⬡</span><span className="agent-openai">◉</span> Explore the agent workspace <span className="copy-symbol">↗</span></Link><a className="book-link" href="mailto:hello@zyron.security?subject=Z-yron%20Demo">Book a Demo</a></div>
    <div className="hero-footnote" id="open-source">Open source. Self-hosted deployment. Bring your own models<br/>and API keys. Built for teams that own their security.</div>
   </div>
   <div className="hero-visual"><ProductPreview/></div>
  </section>
  <section className="capability-strip" id="capabilities"><div><span>01</span><b>Application security</b><small>Web · API · Identity</small></div><div><span>02</span><b>Infrastructure security</b><small>Network · Cloud · Runtime</small></div><div><span>03</span><b>Code & supply chain</b><small>SAST · Dependencies · Secrets</small></div><div><span>04</span><b>AI security</b><small>LLM · Agentic applications</small></div></section>
  <section className="below-fold" id="enterprise"><div className="below-kicker">BUILT FOR THE FULL SECURITY LIFECYCLE</div><h2>From discovery to verified fix.</h2><p>Coordinate specialist agents through one governed workflow — from authorized scope and attack-surface discovery to evidence-backed findings, remediation and retesting.</p><div className="lifecycle">{["Define scope","Discover assets","Assess with agents","Validate evidence","Remediate & retest"].map((x,i)=><div key={x}><span>0{i+1}</span><b>{x}</b></div>)}</div></section>
  <footer className="site-footer" id="docs"><span>© 2026 Z-YRON <i>·</i> OMNI AI CYBERSECURITY</span><span>OPEN SOURCE <i>·</i> BUILT FOR DEVELOPERS</span></footer>
  {showConsent&&<div className="consent-backdrop" onMouseDown={e=>{if(e.target===e.currentTarget)setShowConsent(false)}}><section className="consent-modal"><button className="consent-close" onClick={()=>setShowConsent(false)}>×</button><div className="hero-eyebrow"><span/> AUTHORIZATION REQUIRED</div><h2>Before you test this target</h2><p>Z-yron requires explicit permission before any security assessment. Continuing only opens the workspace preview; it does not send requests or start a scan.</p><div className="consent-target">{domain}</div><label><input type="checkbox" checked={authorized} onChange={e=>setAuthorized(e.target.checked)}/> I own this domain or have explicit written authorization to assess it.</label><button className="consent-submit" disabled={!authorized} onClick={()=>window.location.assign("/workspace")}>Continue to workspace <Arrow/></button></section></div>}
 </main>
}
