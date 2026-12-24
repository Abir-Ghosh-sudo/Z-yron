"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import "./fibre-experience.css";

const VERT = `#version 300 es
precision highp float;
in float aT;
in vec4 aSeed;
uniform vec2 uResolution;
uniform float uTime;
uniform float uStory;
uniform float uIntro;
out float vGlow;
out float vDepth;
void main(){
  float t=aT;
  float id=aSeed.x;
  float phase=aSeed.y*6.28318;
  float speed=.25+aSeed.z*.8;
  float depth=aSeed.w;
  float beat=uStory;
  float fan=1.0-smoothstep(.12,.36,beat);
  float brush=smoothstep(.22,.42,beat)*(1.0-smoothstep(.46,.62,beat));
  float beam=smoothstep(.43,.61,beat)*(1.0-smoothstep(.64,.78,beat));
  float twist=smoothstep(.61,.77,beat)*(1.0-smoothstep(.78,.88,beat));
  float tube=smoothstep(.77,.91,beat)*(1.0-smoothstep(.92,1.0,beat));
  float iris=smoothstep(.9,.99,beat);
  float angle=(id-.5)*2.9 + sin(id*31.0)*.08;
  float wave=sin(t*7.0+phase-uTime*speed)*(.012+.07*brush+.025*fan);
  float x=0.5 + (t-.48)*1.75;
  float y=.5 + (id-.5)*(.18+fan*.9) + sin(t*4.0+phase-uTime*.7)*.035;
  float fanX=1.04-t*2.35;
  float fanY=.53 + (id-.5)*1.1*t + sin(t*4.2+phase-uTime)*.08*t;
  float wallX=.50 + .12*sin(beat*4.0);
  float brushX=wallX-t*1.65;
  float brushY=.5+(id-.5)*(.18+1.4*t)+sin(t*5.0+phase-uTime)*.055;
  float beamX=.64-t*2.0;
  float beamY=.5+(id-.5)*(.03+.48*sin(t*3.14159));
  float twistA=angle+t*6.28318;
  float twistX=.5+cos(twistA)*(.08+.46*sin(t*3.14159));
  float twistY=.5+sin(twistA)*(.08+.46*sin(t*3.14159));
  float tubeA=angle+t*6.28318*2.0;
  float tubeX=.5+cos(tubeA)*(.08+.55*sin(t*6.28318));
  float tubeY=.5+sin(tubeA)*(.08+.55*sin(t*6.28318));
  float irisA=id*6.28318;
  float irisR=mix(.025,.48,t);
  float irisX=.5+cos(irisA)*irisR;
  float irisY=.48+sin(irisA)*irisR;
  vec2 p=vec2(fanX,fanY)*fan + vec2(brushX,brushY)*brush + vec2(beamX,beamY)*beam + vec2(twistX,twistY)*twist + vec2(tubeX,tubeY)*tube + vec2(irisX,irisY)*iris;
  float total=max(fan+brush+beam+twist+tube+iris,.0001);
  p/=total;
  p.x += wave + sin(phase+t*8.0-uTime*1.4)*.009;
  p.y += cos(phase+t*6.0-uTime*1.1)*.009;
  float reveal=smoothstep(0.0,.14,uIntro);
  float visible=step(t, mix(.35,1.0,uIntro));
  vec2 clip=vec2((p.x-.5)*2.0,(.5-p.y)*2.0);
  float perspective=1.0-depth*.25;
  gl_Position=vec4(clip*perspective,depth*.18,1.0);
  gl_PointSize=1.0+depth*2.0;
  vGlow=(.35+aSeed.x*.9)*visible*reveal;
  vDepth=depth;
}
`;
const FRAG = `#version 300 es
precision highp float;
in float vGlow;
in float vDepth;
out vec4 outColor;
void main(){
  float core=pow(max(vGlow,0.0),1.25);
  vec3 gold=mix(vec3(.20,.09,.025),vec3(.91,.66,.30),clamp(vGlow,0.0,1.0));
  gold=mix(gold,vec3(1.0,.91,.72),smoothstep(.78,1.4,vGlow));
  outColor=vec4(gold*core,core*.72);
}
`;

function FibreCanvas({ progress }: { progress: number }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const progressRef = useRef(progress);
  useEffect(() => { progressRef.current = progress; }, [progress]);
  useEffect(() => {
    const el = canvas.current;
    if (!el) return;
    const gl = el.getContext("webgl2", { alpha: false, antialias: false, powerPreference: "high-performance" });
    if (!gl) return;
    const compile = (type: number, source: string) => {
      const shader = gl.createShader(type)!;
      gl.shaderSource(shader, source); gl.compileShader(shader);
      if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) { console.error(gl.getShaderInfoLog(shader)); gl.deleteShader(shader); return null; }
      return shader;
    };
    const vs = compile(gl.VERTEX_SHADER, VERT), fs = compile(gl.FRAGMENT_SHADER, FRAG);
    if (!vs || !fs) return;
    const program = gl.createProgram()!;
    gl.attachShader(program, vs); gl.attachShader(program, fs); gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) { console.error(gl.getProgramInfoLog(program)); return; }
    gl.useProgram(program);
    const count = 1800, segments = 54, verts = count * segments * 2;
    const ts = new Float32Array(verts), seeds = new Float32Array(verts * 4);
    let cursor = 0;
    for (let i=0;i<count;i++) {
      const seed=[(i+.5)/count,Math.random(),Math.random(),Math.random()];
      for(let s=0;s<segments;s++) for(let side=0;side<2;side++) {
        ts[cursor]= (s+side)/segments;
        seeds.set(seed,cursor*4); cursor++;
      }
    }
    const vao=gl.createVertexArray()!; gl.bindVertexArray(vao);
    const tb=gl.createBuffer()!; gl.bindBuffer(gl.ARRAY_BUFFER,tb); gl.bufferData(gl.ARRAY_BUFFER,ts,gl.STATIC_DRAW);
    const tloc=gl.getAttribLocation(program,"aT"); gl.enableVertexAttribArray(tloc); gl.vertexAttribPointer(tloc,1,gl.FLOAT,false,0,0);
    const sb=gl.createBuffer()!; gl.bindBuffer(gl.ARRAY_BUFFER,sb); gl.bufferData(gl.ARRAY_BUFFER,seeds,gl.STATIC_DRAW);
    const sloc=gl.getAttribLocation(program,"aSeed"); gl.enableVertexAttribArray(sloc); gl.vertexAttribPointer(sloc,4,gl.FLOAT,false,0,0);
    const resolution=gl.getUniformLocation(program,"uResolution"), time=gl.getUniformLocation(program,"uTime"), story=gl.getUniformLocation(program,"uStory"), intro=gl.getUniformLocation(program,"uIntro");
    gl.enable(gl.BLEND); gl.blendFunc(gl.ONE,gl.ONE); gl.clearColor(.055,.035,.018,1);
    const start=performance.now();
    let raf=0, last=0, smooth=0, running=true;
    const reduced=window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const resize=()=>{const dpr=Math.min(window.devicePixelRatio||1,1.6);el.width=Math.floor(el.clientWidth*dpr);el.height=Math.floor(el.clientHeight*dpr);gl.viewport(0,0,el.width,el.height);gl.uniform2f(resolution,el.width,el.height);};
    resize(); window.addEventListener("resize",resize);
    const frame=(now:number)=>{
      if(!running)return;
      const dt=Math.min((now-last)/1000,.05); last=now;
      const target=progressRef.current;
      smooth=reduced?target:target+(smooth-target)*Math.exp(-dt/.15);
      gl.clear(gl.COLOR_BUFFER_BIT); gl.uniform1f(time,(now-start)/1000); gl.uniform1f(story,smooth); gl.uniform1f(intro,reduced?1:Math.min(1,(now-start)/1400));
      gl.drawArrays(gl.LINES,0,verts);
      raf=requestAnimationFrame(frame);
    };
    raf=requestAnimationFrame(frame);
    return ()=>{running=false;cancelAnimationFrame(raf);window.removeEventListener("resize",resize);gl.deleteBuffer(tb);gl.deleteBuffer(sb);gl.deleteVertexArray(vao);gl.deleteProgram(program);};
  }, []);
  return <canvas ref={canvas} className="zy-fibre-canvas" aria-hidden="true"/>;
}

function BrandMark(){return <svg viewBox="0 0 38 38" aria-hidden="true"><path d="M5 5h8v8H5zM25 5h8v8h-8zM15 15h8v8h-8zM5 25h8v8H5zM25 25h8v8h-8z" fill="currentColor"/></svg>}

function Dashboard(){
  const stats=[["ASSESSMENTS","1,284","+12.8%"],["VALIDATED ISSUES","326","EVIDENCE-LED"],["ASSETS IN SCOPE","48","AUTHORISED"],["AGENT PROFILES","12","DEFINED ROLES"]];
  const opportunities=[["WEB APP","Application surface","12 assets"],["API GATEWAY","Endpoint review","08 assets"],["CLOUD POSTURE","Infrastructure","16 assets"],["AI SYSTEMS","LLM & agent review","12 assets"]];
  return <div className="zy-dashboard">
    <div className="zy-dash-sidebar"><div className="zy-dash-brand"><BrandMark/><b>Z-YRON</b></div>{["Overview","Assessments","Agent registry","Evidence","Reports"].map((x,i)=><div className={i===0?"active":""} key={x}><span>{["◫","⌕","⎇","◈","▤"][i]}</span>{x}</div>)}<small>CONTROL PLANE / UI PREVIEW</small></div>
    <div className="zy-dash-main"><div className="zy-dash-top"><span>WORKSPACE / OVERVIEW</span><span><i/> LOCAL PREVIEW · NO LIVE SCAN</span></div>
      <div className="zy-dash-heading"><div><small>MONDAY, 20 DECEMBER 2026 / ILLUSTRATIVE DATA</small><h3>Security operations, <em>in focus.</em></h3></div><span className="zy-dash-chip">◈ GOVERNED EXECUTION</span></div>
      <div className="zy-kpis">{stats.map(([a,b,c])=><div key={a}><small>{a}</small><strong>{b}</strong><span>{c}</span></div>)}</div>
      <div className="zy-dash-grid"><section className="zy-dash-card zy-output"><div className="zy-card-head"><div><small>ASSESSMENT ACTIVITY</small><b>Coverage overview</b></div><span>LAST 6 PERIODS</span></div><div className="zy-chart">{[86,58,36,24,14,42].map((v,i)=><div className="zy-bar-wrap" key={i}><div className="zy-bar" style={{height:v+"%"}}/><small>{["APR 12","APR 13","APR 14","APR 15","APR 16","APR 17"][i]}</small></div>)}</div><div className="zy-chart-foot"><span>ILLUSTRATIVE METRICS</span><b>Evidence coverage / trend</b></div></section>
      <section className="zy-dash-card"><div className="zy-card-head"><div><small>RECENT ACTIVITY</small><b>Latest updates</b></div><span>PREVIEW</span></div><div className="zy-news"><i/> <div><b>Scope policy updated</b><small>Immutable target boundary · 12 min</small></div></div><div className="zy-news"><i/> <div><b>Evidence review completed</b><small>Validation queue · 38 min</small></div></div><div className="zy-news"><i/> <div><b>Agent registry refreshed</b><small>Role definitions · 1 hr</small></div></div></section></div>
      <section className="zy-opportunities"><div className="zy-card-head"><div><small>SECURITY DOMAINS</small><b>Connected attack surfaces</b></div><span>04 DOMAINS</span></div><div className="zy-op-grid">{opportunities.map(([a,b,c])=><div key={a}><span>◈</span><small>{a}</small><b>{b}</b><em>{c}</em></div>)}</div></section>
      <div className="zy-dash-foot">DEMO INTERFACE ONLY · NO REAL CUSTOMER METRICS OR LIVE ASSESSMENTS ARE CLAIMED</div>
    </div>
  </div>;
}

export default function FibreLanding(){
  const [progress,setProgress]=useState(0);
  useEffect(()=>{
    const update=()=>{const track=document.querySelector(".zy-track");const max=Math.max(1,(track?.clientHeight||window.innerHeight)-window.innerHeight);setProgress(Math.min(1,Math.max(0,window.scrollY/max)));};
    update();window.addEventListener("scroll",update,{passive:true});window.addEventListener("resize",update);
    return()=>{window.removeEventListener("scroll",update);window.removeEventListener("resize",update);};
  },[]);
  const moments=[{eyebrow:"AUTONOMOUS SECURITY / ONE GOVERNED SYSTEM",title:<>Every surface.<br/><em>One intelligence.</em></>,copy:"A coordinated AI security platform that maps authorised attack surfaces, routes specialist analysis and turns evidence into action."},{eyebrow:"THE PLATFORM / ORCHESTRATION",title:<>A team of specialists.<br/><em>One trusted core.</em></>,copy:"Z-yron connects focused security agents through shared context, explicit permissions and deterministic policy enforcement."},{eyebrow:"THE METHOD / EVIDENCE FIRST",title:<>Find the signal.<br/><em>Prove the risk.</em></>,copy:"Every assessment begins with verified ownership and immutable scope. Every finding must be backed by reproducible evidence."}];
  return <main className="zy-fibre-site">
    <div className="zy-track" aria-hidden="true"/>
    <div className="zy-stage">
      <FibreCanvas progress={progress}/>
      <div className="zy-stage-vignette"/>
      <header className="zy-nav"><Link href="/" className="zy-logo"><BrandMark/><b>Z-yron<span>.</span></b></Link><nav><a href="#platform">PLATFORM</a><a href="#capabilities">CAPABILITIES</a><a href="#workflow">WORKFLOW</a><a href="#open-source">OPEN SOURCE</a></nav><Link className="zy-nav-cta" href="/workspace">OPEN WORKSPACE <span>↗</span></Link></header>
      <div className="zy-corner zy-corner-left">Z-YRON / OMNI SECURITY<br/>CONTROL PLANE · 2026</div><div className="zy-corner zy-corner-right">AUTHORISED SCOPE ONLY<br/>POLICY-GOVERNED EXECUTION</div>
      {moments.map((m,i)=><section key={m.eyebrow} className={"zy-moment zy-moment-"+i} style={{opacity:Math.max(0,1-Math.abs(progress-[.02,.29,.58][i])/.17)}}><div className="zy-eyebrow"><i/>{m.eyebrow}</div><h1>{m.title}</h1><p>{m.copy}</p><div className="zy-moment-actions">{i===0?<><Link href="/workspace" className="zy-button-light">EXPLORE WORKSPACE <span>↗</span></Link><a className="zy-button-dark" href="https://github.com/Abir-Ghosh-sudo/Z-yron" target="_blank" rel="noreferrer">VIEW SOURCE ↗</a></>:<a className="zy-text-link" href={i===1?"#capabilities":"#workflow"}>DISCOVER {i===1?"CAPABILITIES":"THE METHOD"} ↗</a>}</div></section>)}
      <div className="zy-story-index"><span>SCROLL TO EXPLORE</span><i/><b>{String(Math.round(progress*100)).padStart(2,"0")}</b></div>
      <div className="zy-dash-wrap" style={{opacity:Math.max(0,Math.min(1,(progress-.77)/.12)),transform:"translate(-50%, "+(62-Math.min(1,Math.max(0,(progress-.77)/.23))*62)+"%) rotateX("+(48-Math.min(1,Math.max(0,(progress-.77)/.23))*48)+"deg)"}}><Dashboard/></div>
      <div className="zy-dashboard-caption" style={{opacity:Math.max(0,Math.min(1,(progress-.88)/.08))}}><span>THE Z-YRON WORKSPACE</span><Link href="/workspace">ENTER THE CONTROL PLANE ↗</Link></div>
    </div>
    <section className="zy-after-stage" id="capabilities"><div className="zy-after-kicker">THE SECURITY ECOSYSTEM / 01</div><h2>One platform.<br/><em>Every attack surface.</em></h2><p>Web applications · APIs · Identity · Cloud · Network · Source code · AI systems.</p><div className="zy-after-links"><Link href="/workspace">OPEN WORKSPACE ↗</Link><a href="https://github.com/Abir-Ghosh-sudo/Z-yron" target="_blank" rel="noreferrer">EXPLORE THE SOURCE ↗</a></div></section>
    <section className="zy-after-stage zy-after-workflow" id="workflow"><div className="zy-after-kicker">GOVERNED FROM THE FIRST STEP / 02</div><h2>Authorise.<br/><em>Orchestrate. Verify.</em></h2><p>Ownership proof and immutable scope. Policy-gated specialist execution. Evidence-first findings and traceable remediation.</p><div className="zy-pill-row"><span>OWNERSHIP VERIFIED</span><span>IMMUTABLE SCOPE</span><span>ZERO-TRUST WORKERS</span><span>EVIDENCE FIRST</span></div></section>
    <footer className="zy-footer" id="open-source"><div><Link href="/" className="zy-logo"><BrandMark/><b>Z-yron<span>.</span></b></Link><p>One coordinated intelligence layer for security teams.</p></div><div><a href="https://github.com/Abir-Ghosh-sudo/Z-yron" target="_blank" rel="noreferrer">GITHUB ↗</a><Link href="/workspace">WORKSPACE ↗</Link><a href="mailto:hello@zyron.security">CONTACT ↗</a></div><small>OPEN SOURCE · BUILT FOR DEFENDERS · © 2026 Z-YRON</small></footer>
  </main>;
}
