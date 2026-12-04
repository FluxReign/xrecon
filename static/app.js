'use strict';
const $ = id => document.getElementById(id);
const esc = value => String(value ?? '—').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const detail = (label,value) => '<div class="detail"><label>'+esc(label)+'</label><div>'+esc(value)+'</div></div>';
const fmt = value => value === undefined || value === null || value === '' ? 'Not available' : value;
function rows(data) {
  return Object.entries(data || {}).map(([k,v]) => detail(k.replace(/_/g, ' '),Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : fmt(v))).join('') || detail('Status','No data collected');
}
let current = null;
let activeTab = 'overview';
let accessKey = sessionStorage.getItem('xrecon_access_key') || '';

function setTab(tab) {
  activeTab = tab;
  document.querySelectorAll('.nav').forEach(n => n.classList.toggle('active', n.dataset.tab === tab));
  document.querySelectorAll('.view').forEach(v => v.classList.toggle('active', v.id === tab));
  $('breadcrumb').textContent = tab.toUpperCase();
  $('pagetitle').textContent = ({overview:'Intelligence dashboard',network:'Network & TLS',headers:'HTTP & Security',crawl:'Web intelligence',findings:'Research findings'})[tab];
}
document.querySelectorAll('.nav').forEach(b => b.addEventListener('click', () => {
  setTab(b.dataset.tab);
  if (current) $('report').scrollIntoView({behavior:'smooth', block:'start'});
}));
$('today').textContent = new Date().toLocaleDateString(undefined,{year:'numeric',month:'short',day:'numeric'});

function render(data) {
  current = data;
  $('emptyState').hidden = true;
  $('report').hidden = false;
  $('reportDomain').textContent = data.domain;
  $('reportTime').textContent = 'Collected '+new Date(data.timestamp).toLocaleString()+' · '+data.duration_ms.toLocaleString()+' ms';
  for (const [id,key] of Object.entries({countIps:'ips',countLinks:'links',countPages:'pages',countFindings:'findings'})) $(id).textContent = data.summary[key];
  const m = data.modules || {};
  const metadata = m.metadata || {}, http = m.http || {};
  $('overviewDetails').innerHTML = rows({
    'Website title': metadata.title || 'Not available', 'Description': metadata.description || 'Not available',
    'HTTP status': http.status || 'Unavailable', 'Scheme': http.scheme || 'Unavailable',
    'Server': m.technology?.server || 'Unknown', 'Generator': metadata.generator || 'Not disclosed',
    'IP addresses': (data.ips||[]).join(', ')
  });
  $('timeline').innerHTML = [
    ['DNS resolution',data.ips.length+' public address(es) identified'],
    ['TLS certificate',m.tls ? 'TLS negotiated successfully' : 'Unavailable or failed'],
    ['Website inspection',http.status ? 'HTTP '+http.status+' response received' : 'No HTTP response'],
    ['Link discovery',data.links.length+' links found'],
    ['Same-host crawling',data.pages.length+' secondary pages requested'],
    ['Observations',data.findings.length+' informational findings']
  ].map(([title,desc]) => '<div class="timeline-item">'+esc(title)+'<small>'+esc(desc)+'</small></div>').join('');
  $('dnsList').innerHTML = rows({Domain:data.domain,...Object.fromEntries(data.ips.map((ip,i)=>['Address '+(i+1),ip]))});
  $('tlsList').innerHTML = rows(m.tls || {status:'Certificate information unavailable'});
  $('httpList').innerHTML = rows({'HTTP status':http.status,...(http.headers || {})});
  $('securityList').innerHTML = rows(Object.fromEntries(Object.entries(m.security_headers || {}).map(([k,v])=>[k,v || 'NOT OBSERVED'])));
  $('linkList').innerHTML = data.links.length ?
    data.links.map((l,i)=>detail((i+1)+' · '+(l.internal?'INTERNAL':'EXTERNAL'),l.url)).join('') :
    detail('Links','No discoverable homepage links');
  let site = '';
  for (const name of ['robots','sitemap','security_txt']) {
    const x = m[name] || {};
    site += detail(name.replace('_','.'),x.error || 'HTTP '+(x.status ?? 'unavailable'));
    if(x.content) site += detail('Preview',x.content.slice(0,600));
  }
  for (const p of data.pages) site += detail(p.path,p.error || 'HTTP '+p.status+' · '+p.bytes+' bytes');
  $('siteFiles').innerHTML = site;
  $('findingList').innerHTML = (data.findings.map(f=>
    '<div class="finding"><span class="severity '+esc(f.level)+'">'+esc(f.level.toUpperCase())+' · '+esc(f.source)+'</span><strong>'+esc(f.title)+'</strong><p>'+esc(f.description)+'</p></div>'
  ).join('') || '<div class="finding">No header or TLS observations were flagged.</div>') +
  data.errors.map(e=>'<div class="finding"><span class="severity">LIMITATION</span><p>'+esc(e)+'</p></div>').join('');
  setTab(activeTab);
}

async function api(path,options={}) {
  const response = await fetch(path,{...options,headers:{...(options.headers || {}),'X-Access-Key':accessKey}});
  let data;
  try { data = await response.json(); } catch(_) { throw new Error('Unexpected response from server (HTTP '+response.status+')'); }
  if (!response.ok) throw Error(data.error || 'HTTP '+response.status);
  return data;
}
async function refreshHistory() {
  try {
    const response = await api('/api/history');
    const items = response.items || [];
    $('historyList').innerHTML = items.length ?
      items.map(x=>'<button class="history-entry" data-id="'+esc(x.id)+'"><strong>'+esc(x.domain)+'</strong><small>'+esc(new Date(x.timestamp).toLocaleString())+'</small><span>OPEN REPORT →</span></button>').join('') :
      '<span class="muted">No saved investigations yet. Run your first scan above.</span>';
    document.querySelectorAll('.history-entry').forEach(b=>b.addEventListener('click',async()=>{
      try {
        render(await api('/api/reports/'+encodeURIComponent(b.dataset.id)));
        $('report').scrollIntoView({behavior:'smooth',block:'start'});
      } catch(e) { $('error').textContent = e.message; }
    }));
  } catch(ex) { $('historyList').textContent='History unavailable: '+ex.message; }
}
function showApp() {
  sessionStorage.setItem('xrecon_access_key',accessKey);
  $('authGate').hidden = true;
  $('appShell').hidden = false;
  refreshHistory();
}
async function unlock(event) {
  if(event) event.preventDefault();
  accessKey = $('accessKey').value.trim();
  try {
    await api('/api/auth');
    $('authError').textContent = '';
    showApp();
  } catch(ex) { $('authError').textContent='Access denied. Check the deployment key.'; }
}
$('authForm').addEventListener('submit',unlock);
$('refreshHistory').addEventListener('click',refreshHistory);
if(accessKey) { $('accessKey').value=accessKey; unlock(); }
else (async()=>{
  try { await api('/api/auth'); showApp(); } catch(_) {}
})();
$('scanform').addEventListener('submit',async e=>{
  e.preventDefault();
  $('error').textContent='';
  $('scanbutton').disabled=true;
  $('scanbutton').textContent='SCANNING…';
  $('progressWrap').hidden=false;
  try {
    const data=await api('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:$('target').value,crawl:$('crawlToggle').checked})});
    render(data);
    refreshHistory();
    $('report').scrollIntoView({behavior:'smooth',block:'start'});
  } catch(ex) {
    $('error').textContent=ex.message;
  } finally {
    $('scanbutton').disabled=false;
    $('scanbutton').textContent='◉   RUN SCAN';
    $('progressWrap').hidden=true;
  }
});
function download(content,type,ext){
  if(!current)return;
  const blob=new Blob([content],{type});
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a');
  a.href=url;
  a.download='xrecon_'+current.domain+'_'+new Date().toISOString().slice(0,10)+'.'+ext;
  a.click();
  setTimeout(()=>URL.revokeObjectURL(url),500);
}
$('jsonBtn').addEventListener('click',()=>current&&download(JSON.stringify(current,null,2),'application/json','json'));
$('csvBtn').addEventListener('click',()=>{
  if(!current)return;
  const entries=[
    ['section','key','value'],
    ...Object.entries({domain:current.domain,timestamp:current.timestamp,...current.summary}).map(([k,v])=>['summary',k,v]),
    ...Object.entries(current.modules).flatMap(([name,data])=>Object.entries(data || {}).map(([k,v])=>[name,k,typeof v==='object'?JSON.stringify(v):v])),
    ...current.links.map(l=>['link',l.internal?'internal':'external',l.url]),
    ...current.findings.map(f=>['finding',f.title,f.description])
  ];
  // Guard against spreadsheet formula injection when opening exported CSV.
  const cell = v => {let s=String(v ?? '');if(/^[=+@\t\r]/.test(s.trimStart()))s="'"+s;return '"'+s.replace(/"/g,'""')+'"';};
  download(entries.map(r=>r.map(cell).join(',')).join('\r\n'),'text/csv','csv');
});
$('printBtn').addEventListener('click',()=>current&&window.print());
