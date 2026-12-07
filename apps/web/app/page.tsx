"use client";

import { useEffect, useState } from "react";
import gsap from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";

const agents = [
  ["01", "Reconnaissance", "Asset discovery & exposure mapping", "RECON"],
  ["02", "Application security", "Web, API & identity assessment", "WEB / API"],
  ["03", "Code intelligence", "SAST, secrets & supply chain", "SOURCE"],
  ["04", "Evidence validation", "Confidence scoring & verification", "PROOF"],
];

const activity = [
  ["09:42:18", "Scope snapshot sealed", "POLICY", "good"],
  ["09:41:52", "18 specialist profiles loaded", "ORCHESTRATOR", "neutral"],
  ["09:40:07", "Provider health check ready", "MODEL GATEWAY", "good"],
  ["09:38:31", "Sandbox policy enforced", "EXECUTION", "good"],
];

function ArrowUpRight() {
  return <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M4 16 16 4M6 4h10v10" /></svg>;
}

function Mark({ className = "" }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 100 100" fill="none" aria-hidden="true">
      <path d="M50 5 61.5 34.5 91 50 61.5 65.5 50 95 38.5 65.5 9 50 38.5 34.5 50 5Z" stroke="currentColor" strokeWidth="1.2" />
      <path d="M50 22 57 43 78 50 57 57 50 78 43 57 22 50 43 43 50 22Z" stroke="currentColor" strokeWidth="1.2" />
      <circle cx="50" cy="50" r="5" fill="currentColor" />
      <circle cx="50" cy="50" r="39" stroke="currentColor" strokeOpacity=".24" strokeDasharray="2 6" />
    </svg>
  );
}

export default function Home() {
  const [menuOpen, setMenuOpen] = useState(false);
  const [activeTab, setActiveTab] = useState("Overview");
  const [target, setTarget] = useState("");

  useEffect(() => {
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduceMotion) return;
    gsap.registerPlugin(ScrollTrigger);
    const ctx = gsap.context(() => {
      gsap.from(".hero-copy > *", {
        y: 28, opacity: 0, duration: 0.9, stagger: 0.12, ease: "power3.out",
      });
      gsap.from(".hero-visual", {
        scale: 0.88, opacity: 0, duration: 1.2, delay: 0.25, ease: "power3.out",
      });
      gsap.utils.toArray<HTMLElement>(".reveal").forEach((element) => {
        gsap.from(element, {
          y: 34, opacity: 0, duration: 0.8, ease: "power3.out",
          scrollTrigger: { trigger: element, start: "top 88%", once: true },
        });
      });
      const spin = gsap.timeline({
        scrollTrigger: {
          trigger: "#pin-windmill",
          start: "50% 50%",
          endTrigger: "#pin-windmill-wrap",
          end: "bottom 50%",
          scrub: 1,
          pin: true,
          anticipatePin: 1,
        },
      });
      spin.to("#pin-windmill-svg", { rotation: 900, ease: "none" });
      gsap.to(".orbit-small", {
        rotation: -360, transformOrigin: "50% 50%", duration: 24, repeat: -1, ease: "none",
      });
    });
    return () => ctx.revert();
  }, []);

  const closeMenu = () => setMenuOpen(false);

  return (
    <main>
      <div className="announcement"><span className="announcement-dot" /> POLICY-GOVERNED SECURITY OPERATIONS <span className="announcement-sep">/</span> BUILT FOR AUTHORIZED TESTING</div>
      <header className="site-header">
        <a className="brand" href="#" aria-label="Z-yron home"><Mark /><span>Z<span className="brand-hyphen">—</span>YRON</span></a>
        <button className="menu-toggle" onClick={() => setMenuOpen(!menuOpen)} aria-label="Toggle navigation" aria-expanded={menuOpen}><span /><span /></button>
        <nav className={menuOpen ? "nav-links open" : "nav-links"}>
          <a href="#platform" onClick={closeMenu}>Platform</a>
          <a href="#agents" onClick={closeMenu}>Agents</a>
          <a href="#method" onClick={closeMenu}>Method</a>
          <a href="#workspace" onClick={closeMenu}>Workspace</a>
        </nav>
        <a className="header-cta" href="#workspace">Enter workspace <ArrowUpRight /></a>
      </header>

      <section className="hero" id="platform">
        <div className="hero-grain" />
        <div className="hero-copy">
          <div className="eyebrow"><span className="eyebrow-line" /> AUTONOMOUS SECURITY. HUMAN GOVERNANCE.</div>
          <h1>See the<br /><em>weak point.</em><br />Before they do.</h1>
          <p className="hero-description">An autonomous security operations platform that thinks in systems, acts within scope, and reports only what the evidence can prove.</p>
          <div className="hero-actions">
            <a className="button-primary" href="#workspace">Explore the workspace <ArrowUpRight /></a>
            <a className="text-link" href="#method">How it works <span>↓</span></a>
          </div>
          <div className="hero-footnote"><span className="tiny-cross">✳</span> BUILT AROUND AUTHORIZATION, NOT ASSUMPTION</div>
        </div>
        <div className="hero-visual" aria-label="Abstract Z-yron security system emblem">
          <div className="visual-index">FIG. 001 <span>THE ZYRON CORE</span></div>
          <div className="visual-ring ring-one" />
          <div className="visual-ring ring-two" />
          <div className="visual-ring ring-three" />
          <div className="visual-cross cross-a">+</div><div className="visual-cross cross-b">+</div>
          <div className="orbit-small"><i /><i /><i /></div>
          <Mark className="hero-mark" />
          <div className="visual-coordinates">23° 42′ N<br />90° 24′ E</div>
          <div className="visual-caption"><span>01 / 04</span> INTELLIGENCE IN MOTION</div>
        </div>
        <div className="hero-bottom"><span>01 — INTRODUCTION</span><span>SCROLL TO EXPLORE <b>↓</b></span><span>EST. FOR THE UNKNOWN</span></div>
      </section>

      <section className="manifesto section-pad" id="method">
        <div className="section-kicker reveal"><span>01</span> / THE PRINCIPLE</div>
        <div className="manifesto-grid">
          <h2 className="reveal">Autonomy is<br />power. <em>Control</em><br />is the point.</h2>
          <div className="manifesto-aside reveal">
            <p className="large-copy">Security testing should move fast without moving blindly.</p>
            <p className="body-copy">Z-yron coordinates specialist AI agents with deterministic policy enforcement, isolated execution and evidence-led validation. Every action has a boundary. Every finding has a reason.</p>
            <a className="under-link" href="#agents">Meet the system <ArrowUpRight /></a>
          </div>
        </div>
      </section>

      <section className="pin-wrap" id="pin-windmill-wrap">
        <div className="pin-stage" id="pin-windmill">
          <div className="pin-topline"><span>02 / SYSTEM MOTION</span><span>SCROLL-DRIVEN / 900° ROTATION</span></div>
          <div className="pin-center">
            <div className="pin-orbit orbit-a" /><div className="pin-orbit orbit-b" />
            <svg id="pin-windmill-svg" viewBox="0 0 500 500" className="pin-emblem" fill="none" aria-label="Rotating Z-yron security emblem">
              <circle cx="250" cy="250" r="224" stroke="currentColor" strokeOpacity=".22" strokeDasharray="2 9" />
              <circle cx="250" cy="250" r="182" stroke="currentColor" strokeOpacity=".38" />
              <path d="M250 42 292 208 458 250 292 292 250 458 208 292 42 250 208 208 250 42Z" stroke="currentColor" strokeWidth="1.2" />
              <path d="M250 112 278 222 388 250 278 278 250 388 222 278 112 250 222 222 250 112Z" stroke="currentColor" strokeWidth="1.2" />
              <path d="M250 178 268 232 322 250 268 268 250 322 232 268 178 250 232 232 250 178Z" fill="currentColor" fillOpacity=".08" stroke="currentColor" />
              <circle cx="250" cy="250" r="12" fill="currentColor" />
              <path d="M250 8v26M250 466v26M8 250h26M466 250h26" stroke="currentColor" strokeWidth="1.5" />
            </svg>
            <div className="pin-core-label">SCOPE <span>→</span> SIGNAL <span>→</span> PROOF</div>
          </div>
          <div className="pin-bottomline"><span>THE ENGINE DOES NOT GUESS.</span><span>IT VERIFIES.</span></div>
        </div>
      </section>

      <section className="agents-section section-pad" id="agents">
        <div className="section-heading reveal"><div className="section-kicker"><span>03</span> / SPECIALIST NETWORK</div><p>One system. Focused intelligence.</p></div>
        <div className="agents-intro reveal"><h2>Different minds.<br /><em>One mission.</em></h2><p>Specialist agents work in defined roles, orchestrated by a central planner and constrained by a policy engine that no model can override.</p></div>
        <div className="agent-list">
          {agents.map(([number, name, description, tag]) => (
            <article className="agent-row reveal" key={number}>
              <span className="agent-number">{number}</span><div className="agent-name">{name}</div><p>{description}</p><span className="agent-tag">{tag}</span><ArrowUpRight />
            </article>
          ))}
        </div>
        <div className="agents-note"><span>+ 14 SPECIALIST PROFILES</span><span>18 TOTAL / POLICY-BOUND</span></div>
      </section>

      <section className="principles section-pad">
        <div className="section-kicker reveal"><span>04</span> / BUILT-IN GUARANTEES</div>
        <div className="principle-grid">
          <article className="principle-card reveal"><span className="principle-index">A / 01</span><div className="principle-icon">◎</div><h3>Scope is law.</h3><p>Immutable authorization snapshots define exactly what can be assessed. Agents cannot widen the boundary.</p></article>
          <article className="principle-card reveal"><span className="principle-index">B / 02</span><div className="principle-icon">⌁</div><h3>Execution is isolated.</h3><p>Tools run inside constrained sandboxes with explicit permissions, resource limits and audit trails.</p></article>
          <article className="principle-card reveal"><span className="principle-index">C / 03</span><div className="principle-icon">⌖</div><h3>Evidence earns trust.</h3><p>Independent validation separates confirmed findings from hypotheses and false positives.</p></article>
        </div>
      </section>

      <section className="workspace-section section-pad" id="workspace">
        <div className="section-kicker reveal"><span>05</span> / COMMAND SURFACE</div>
        <div className="workspace-heading reveal"><div><h2>Clarity at<br /><em>every layer.</em></h2><p>A preview of the Z-yron operations workspace.</p></div><span className="workspace-status"><i /> SYSTEM FOUNDATION / PREVIEW</span></div>
        <div className="console reveal">
          <div className="console-top"><div className="console-brand"><Mark /> Z—YRON <span>/ COMMAND</span></div><div className="console-window"><i /><i /><i /></div><span className="console-mode">LOCAL PREVIEW</span></div>
          <div className="console-body">
            <aside className="console-sidebar"><span className="side-label">WORKSPACE</span>{["Overview", "Assessments", "Assets", "Agent network", "Evidence", "Reports"].map((tab) => <button key={tab} className={activeTab === tab ? "side-item active" : "side-item"} onClick={() => setActiveTab(tab)}><span className="side-glyph">{tab === "Overview" ? "◫" : tab === "Assessments" ? "⌁" : tab === "Assets" ? "◇" : tab === "Agent network" ? "✳" : tab === "Evidence" ? "◎" : "▤"}</span>{tab}</button>)}<div className="sidebar-bottom"><span className="online-dot" /> POLICY ENGINE READY</div></aside>
            <div className="console-main">
              <div className="console-title"><div><span className="console-overline">COMMAND / {activeTab.toUpperCase()}</span><h3>{activeTab === "Overview" ? "Operations overview" : activeTab}</h3></div><span className="date-label">ENVIRONMENT: LOCAL</span></div>
              <div className="metric-grid"><div className="metric"><span>REGISTERED AGENTS</span><strong>18</strong><small><i /> PROFILES LOADED</small></div><div className="metric"><span>POLICY STATUS</span><strong className="metric-word">ENFORCED</strong><small><i /> SCOPE REQUIRED</small></div><div className="metric"><span>PROVIDERS</span><strong>11</strong><small>HEALTH CHECK AVAILABLE</small></div></div>
              <div className="console-lower"><div className="activity-panel"><div className="panel-head"><span>RECENT SYSTEM ACTIVITY</span><span>LOCAL PREVIEW</span></div>{activity.map(([time, label, source, status]) => <div className="activity-row" key={time}><time>{time}</time><span className={status === "good" ? "activity-dot good" : "activity-dot"} /><div>{label}<small>{source}</small></div><b>RECORDED</b></div>)}</div><div className="scope-panel"><div className="panel-head"><span>NEW ASSESSMENT</span><span>01 / INPUT</span></div><label htmlFor="target-input">AUTHORIZED TARGET</label><input id="target-input" value={target} onChange={(event) => setTarget(event.target.value)} placeholder="https://your-domain.com" /><p>Only assess assets you own or have explicit written permission to test.</p><button className="scope-button" onClick={() => setTarget("")}>CLEAR TARGET <span>↗</span></button></div></div>
              <div className="console-foot"><span><i /> POLICY ENGINE ACTIVE</span><span>NO SCAN STARTED · DEMO DATA ONLY</span><span>ZYRON / 0.1.0</span></div>
            </div>
          </div>
        </div>
        <p className="preview-disclaimer">Workspace preview uses illustrative data only. No scan is launched from this page.</p>
      </section>

      <section className="closing section-pad">
        <div className="closing-mark"><Mark /></div>
        <div className="section-kicker reveal"><span>06</span> / THE NEXT MOVE</div>
        <h2 className="reveal">Make security<br /><em>measurable.</em></h2>
        <p className="reveal">Built to turn complex security signals into decisions teams can stand behind.</p>
        <a className="button-primary reveal" href="https://github.com/Abir-Ghosh-sudo/Z-yron" target="_blank" rel="noreferrer">Explore the source <ArrowUpRight /></a>
      </section>

      <footer className="site-footer"><a className="brand footer-brand" href="#"><Mark /><span>Z<span className="brand-hyphen">—</span>YRON</span></a><span>AUTHORIZED BY DESIGN. EVIDENCE BY DEFAULT.</span><span>© 2026 Z-YRON / APACHE 2.0</span></footer>
    </main>
  );
}
