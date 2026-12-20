from fastapi import FastAPI
from fastapi.responses import HTMLResponse, FileResponse
from app.api.routes import router

VERSION = "0.6.0"

app = FastAPI(
    title="SentinelX API",
    description=(
        "Explainable, evidence-linked cloud security investigation prototype. "
        "Version 0.4 adds a conservative IAM identity-policy subset analyzer."
    ),
    version=VERSION,
)
app.include_router(router)


@app.get("/health", tags=["system"])
def health():
    return {"status": "ok", "service": "sentinelx-api", "version": VERSION}


DASHBOARD_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SentinelX | Investigation Graph</title>
<style>
:root{color-scheme:dark;--bg:#0b1220;--panel:#111c2e;--line:#26364d;--muted:#9fb0c6;--text:#e8eef7;--accent:#55d6be;--warn:#f6bd60;--red:#f28482}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 Inter,Segoe UI,Arial,sans-serif}.wrap{max-width:1440px;margin:auto;padding:28px}.top{display:flex;justify-content:space-between;align-items:center;gap:20px;flex-wrap:wrap}.brand{font-size:28px;font-weight:750;letter-spacing:.3px}.brand span{color:var(--accent)}.sub{color:var(--muted);margin-top:3px}.controls{display:flex;gap:10px;align-items:center}select,button{background:var(--panel);border:1px solid var(--line);color:var(--text);border-radius:8px;padding:10px 13px;font:inherit}button{background:#167d73;border-color:#167d73;cursor:pointer;font-weight:650}.cards{display:grid;grid-template-columns:repeat(4,minmax(130px,1fr));gap:12px;margin:24px 0}.card,.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px}.card{padding:15px 17px}.label{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.08em}.value{font-size:25px;font-weight:700;margin-top:5px}.panel{padding:18px}.panelhead{display:flex;justify-content:space-between;gap:12px;align-items:center;margin-bottom:12px;flex-wrap:wrap}.panel h2{font-size:16px;margin:0}.legend{display:flex;gap:13px;flex-wrap:wrap;color:var(--muted);font-size:12px}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:5px}.graphbox{overflow:auto;background:#0c1728;border:1px solid var(--line);border-radius:9px;min-height:490px}svg{display:block;min-width:900px;width:100%;height:520px}.edge{stroke:#61758f;stroke-width:1.5;opacity:.72}.edge.derived{stroke-dasharray:5 5;stroke:#d2a85d}.node circle{stroke-width:2;fill:#14243a}.node text{fill:var(--text);font-size:11px;text-anchor:middle;pointer-events:none}.node.account circle{stroke:#7aa2f7}.node.identity circle{stroke:#55d6be}.node.access_key circle{stroke:#f6bd60}.node.permission_change circle{stroke:#f28482}.node.resource circle{stroke:#b8a1ff}.node.event circle{stroke:#8da6bd}.node.finding circle{stroke:#f6bd60}.node.incident circle{stroke:#f28482}.foot{color:var(--muted);font-size:12px;margin-top:14px}.error{color:#ff9d9d;padding:12px}.api{color:var(--accent);text-decoration:none}.api:hover{text-decoration:underline}@media(max-width:700px){.wrap{padding:16px}.cards{grid-template-columns:repeat(2,1fr)}.brand{font-size:23px}}
</style></head><body><main class="wrap"><header class="top"><div><div class="brand"><span>Sentinel</span>X</div><div class="sub">Evidence-linked cloud security investigation Â· Local synthetic demo Â· v0.6.0</div></div><div class="controls"><a class="api" href="/iam">IAM Policy Explorer</a><label for="scenario">Scenario</label><select id="scenario"><option value="suspicious">Suspicious activity</option><option value="approved">Approved change</option></select><button id="load">Load graph</button></div></header>
<section class="cards"><div class="card"><div class="label">Graph nodes</div><div class="value" id="nodes">â€”</div></div><div class="card"><div class="label">Relationships</div><div class="value" id="edges">â€”</div></div><div class="card"><div class="label">Findings</div><div class="value" id="findings">â€”</div></div><div class="card"><div class="label">Incidents</div><div class="value" id="incidents">â€”</div></div></section>
<section class="panel"><div class="panelhead"><h2>Attack relationship graph</h2><div class="legend"><span><i class="dot" style="background:#55d6be"></i>Identity</span><span><i class="dot" style="background:#f6bd60"></i>Credential / finding</span><span><i class="dot" style="background:#f28482"></i>Policy change / incident</span><span><i class="dot" style="background:#b8a1ff"></i>Resource</span><span>Dashed = derived relationship</span></div></div><div class="graphbox"><svg id="graph" viewBox="0 0 1200 520" role="img" aria-label="Evidence-backed attack relationship graph"></svg></div><div id="status" class="foot">Loading graphâ€¦</div></section>
<section class="panel" style="margin-top:14px"><h2>Interpretation & limits</h2><ul id="notes" class="foot"></ul><p class="foot">This demo uses fabricated events only. It does not connect to AWS, validate approval tickets, perform complete AWS authorization evaluation, or perform response actions. <a class="api" href="/docs">Open API documentation</a>.</p></section></main>
<script>
const svg=document.getElementById('graph'),ns='http://www.w3.org/2000/svg';function el(tag,attrs={}){const n=document.createElementNS(ns,tag);for(const [k,v] of Object.entries(attrs))n.setAttribute(k,v);return n;}function short(s,n=23){return s.length>n?s.slice(0,n-1)+'â€¦':s;}async function load(){const scenario=document.getElementById('scenario').value;document.getElementById('status').textContent='Loading '+scenario+' scenarioâ€¦';try{const r=await fetch('/api/v1/demo/attack-graph?scenario='+scenario);if(!r.ok)throw new Error('API returned '+r.status);const d=await r.json();svg.replaceChildren();const order=['account','identity','event','access_key','permission_change','resource','finding','incident'];const cols={};for(const t of order)cols[t]=d.nodes.filter(n=>n.node_type===t);const pos={};const xStep=1100/(order.length-1);order.forEach((type,i)=>{const arr=cols[type];arr.forEach((node,j)=>{pos[node.node_id]={x:50+i*xStep,y:55+(j+1)*(400/(arr.length+1))};});});d.edges.forEach(edge=>{const a=pos[edge.source],b=pos[edge.target];if(!a||!b)return;svg.appendChild(el('line',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,class:'edge '+(edge.basis==='derived'?'derived':'')}));});d.nodes.forEach(node=>{const p=pos[node.node_id];if(!p)return;const g=el('g',{class:'node '+node.node_type});const c=el('circle',{cx:p.x,cy:p.y,r:node.node_type==='incident'?22:18});const t=el('text',{x:p.x,y:p.y+34});t.textContent=short(node.label);g.append(c,t);g.appendChild(el('title'));g.lastChild.textContent=node.node_type+' Â· '+node.label;svg.appendChild(g);});document.getElementById('nodes').textContent=d.summary.nodes;document.getElementById('edges').textContent=d.summary.edges;document.getElementById('findings').textContent=d.summary.nodes_finding||0;document.getElementById('incidents').textContent=d.summary.nodes_incident||0;const notes=[...d.interpretation,...d.limitations];const ul=document.getElementById('notes');ul.replaceChildren();notes.forEach(note=>{const li=document.createElement('li');li.textContent=note;ul.appendChild(li);});document.getElementById('status').textContent='Loaded '+scenario+' graph Â· '+d.nodes.length+' nodes Â· '+d.edges.length+' relationships. Hover a node for its type and label.';}catch(e){document.getElementById('status').textContent='Unable to load graph: '+e.message;}}document.getElementById('load').addEventListener('click',load);document.getElementById('scenario').addEventListener('change',load);load();
</script></body></html>"""


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def dashboard():
    return DASHBOARD_HTML


@app.get("/iam", response_class=HTMLResponse, include_in_schema=False)
def iam_dashboard():
    return FileResponse("app/iam_dashboard.html")
@app.get("/analyst", response_class=HTMLResponse, include_in_schema=False)
def analyst_dashboard():
    return FileResponse("app/analyst_dashboard.html")
