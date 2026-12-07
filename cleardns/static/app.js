'use strict';
// ClearDNS dashboard has no third-party dependencies and never embeds tokens in URLs.
const $ = id => document.getElementById(id);
const tokenKey = 'cleardns-admin';
let token = sessionStorage.getItem(tokenKey) || '';
let currentTab = 'deny';
let cachedRules = {allow:[], deny:[]};
let credential = null;

const fmt = n => new Intl.NumberFormat('en-US').format(n || 0);
const when = n => n ? new Date(n*1000).toLocaleString() : 'Never';
const el = (tag, cls, content) => {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (content !== undefined) node.textContent = content;
  return node;
};
function announce(message, ok = true) {
  const b = $('banner'); b.textContent = message; b.className = 'banner'+(ok?' success':''); b.hidden = false;
}
async function api(route, opts={}) {
  const r = await fetch('/api/'+route, {method:opts.method||'GET',
    headers:{'Authorization':'Bearer '+token, ...(opts.body?{'Content-Type':'application/json'}:{})},
    body:opts.body?JSON.stringify(opts.body):undefined, cache:'no-store'});
  if (r.status === 401) { showLogin('Your admin token is invalid or expired.'); throw new Error('Authentication rejected'); }
  let body;
  try { body = await r.json(); } catch { throw new Error('Server returned unreadable data'); }
  if (!r.ok) throw new Error(body.detail || 'Request failed ('+r.status+')');
  return body;
}
function showLogin(message='') {
  $('login').hidden = false; $('dashboard').hidden = true; $('signout').hidden = true;
  $('server-state').textContent = 'AUTH REQUIRED';
  $('login-error').textContent=message; $('login-error').hidden=!message;
}
function showDashboard() {
  $('login').hidden = true; $('dashboard').hidden = false; $('signout').hidden = false;
  $('server-state').textContent='CONSOLE CONNECTED';
}
function dateUTC(n){ return n.toISOString().slice(0,10); }
function renderChart(days) {
  const box=$('chart'); box.replaceChildren(); const byDate=new Map(days.map(d=>[d.day,d]));
  const base = new Date(); base.setUTCHours(0,0,0,0);
  const fourteen=[];
  for(let i=13;i>=0;i--){const day=new Date(base.getTime()-i*86400000);fourteen.push({day:dateUTC(day), label:day.toLocaleDateString('en-US',{weekday:'short',timeZone:'UTC'}),...(byDate.get(dateUTC(day))||{})});}
  const max=Math.max(1,...fourteen.map(d=>(d.blocked||0)+(d.allowed||0)));
  fourteen.forEach((d,i)=>{
    const group=el('div','chart-item'); group.title=`${d.day}: ${fmt(d.blocked)} blocked, ${fmt(d.allowed)} allowed`;
    const bars=el('div','chart-bars');
    const block=el('div','chart-bar chart-block');block.style.height=`${Math.max(1,(d.blocked||0)/max*100)}%`;
    const allow=el('div','chart-bar chart-allow');allow.style.height=`${Math.max(1,(d.allowed||0)/max*100)}%`;
    bars.append(block,allow);group.append(bars,el('span','chart-label',i%2===0?d.label:''));box.append(group);
  });
}
function renderRules() {
  $('deny-count').textContent=fmt(cachedRules.deny.length);
  $('allow-count').textContent=fmt(cachedRules.allow.length);
  document.querySelectorAll('.tab').forEach(b=>b.classList.toggle('active',b.dataset.tab===currentTab));
  const target=$('rule-items');target.replaceChildren();
  if(!cachedRules[currentTab].length){target.append(el('div','empty','No custom '+currentTab+' rules yet.'));return;}
  cachedRules[currentTab].forEach(domain=>{
    const row=el('div','row');row.append(el('span','',domain));
    const remove=el('button','quiet','Remove'); remove.type='button';
    remove.addEventListener('click',async()=>{
      try{await api('rules',{method:'DELETE',body:{kind:currentTab,domain}});await loadRules();announce('Rule removed.');}
      catch(e){announce(e.message,false);}
    });row.append(remove);target.append(row);
  });
}
async function loadRules(){cachedRules=await api('rules');renderRules();}
function renderDevices(devices){
  const target=$('devices');target.replaceChildren();
  if(!devices.length){target.append(el('div','empty','No devices. Create one to start filtering.'));return;}
  devices.forEach(d=>{
    const row=el('div','row'); const info=el('div');info.append(el('strong','',d.name),el('small','',`Device #${d.id} · Last query ${when(d.last_seen)}`)); row.append(info);
    const remove=el('button','quiet','Revoke');remove.type='button';
    remove.addEventListener('click',async()=>{
      if(!confirm(`Revoke ${d.name}? Its DNS profile will stop working immediately.`)) return;
      try{await api('clients/'+d.id,{method:'DELETE'});await refresh();announce(`Revoked ${d.name}. Remove its old profile from the device.`);}
      catch(e){announce(e.message,false);}
    });row.append(remove);target.append(row);
  });
}
async function refresh(){
  const result=await api('status');showDashboard();
  const total=result.stats.totals; $('m-blocked').textContent=fmt(total.blocked);
  $('m-allowed').textContent=fmt(total.allowed); $('m-domains').textContent=fmt(result.filter.domains);
  $('m-rate').textContent=(100*(total.blocked/(total.allowed+total.blocked||1))).toFixed(1)+'%';
  $('toggle-enabled').checked=result.settings.enabled; $('toggle-logs').checked=result.settings.query_logs;
  if(!result.settings.query_logs) $('history').textContent='Query history is disabled by default.';
  $('protection-badge').textContent=result.settings.enabled?'ON':'PAUSED';
  $('protection-badge').classList.toggle('off',!result.settings.enabled);
  $('last-refresh').textContent=when(result.filter.refreshed_at);
  $('failure-count').textContent=fmt(total.failed); $('sources').textContent=result.filter.sources;
  renderChart(result.stats.days);renderDevices(result.devices);await loadRules();
  if(result.filter.error)announce('Blocklist refresh warning: '+result.filter.error,false);
  else if(!result.filter.domains)announce('No blocklist loaded. Blocking is not effective yet.',false);
}
$('login-form').addEventListener('submit',async ev=>{
  ev.preventDefault();token=$('access-token').value.trim();
  try{await refresh();sessionStorage.setItem(tokenKey,token);$('access-token').value='';$('login-error').hidden=true;}
  catch(e){showLogin(e.message);}
});
$('signout').addEventListener('click',()=>{sessionStorage.removeItem(tokenKey);token='';showLogin();});
$('refresh-data').addEventListener('click',async()=>{try{await refresh();announce('Latest numbers loaded.');}catch(e){announce(e.message,false);}});
$('refresh-lists').addEventListener('click',async ev=>{
  const btn=ev.currentTarget;btn.disabled=true;
  try{const result=await api('refresh',{method:'POST'});await refresh();announce(result.error?'Some lists failed: '+result.error:`Updated ${fmt(result.domains)} domains.`,!result.error);}
  catch(e){announce(e.message,false);}finally{btn.disabled=false;}
});
for(const [id,key] of [['toggle-enabled','enabled'],['toggle-logs','query_logs']]){
  $(id).addEventListener('change',async e=>{
    const checked=e.target.checked;
    try{await api('settings',{method:'PATCH',body:{[key]:checked}});await refresh();announce(key==='enabled'?(checked?'Filtering active.':'Filtering paused for all devices.'):(checked?'Query history enabled for 24 hours.':'Query history disabled and erased.'));}
    catch(err){e.target.checked=!checked;announce(err.message,false);}
  });
}
$('rule-form').addEventListener('submit',async e=>{
  e.preventDefault(); const kind=$('rule-kind').value;const domain=$('rule-domain').value.trim();
  try{await api('rules',{method:'POST',body:{kind,domain}});$('rule-domain').value='';currentTab=kind;await loadRules();announce('Rule added: '+domain);}
  catch(err){announce(err.message,false);}
});
document.querySelectorAll('.tab').forEach(btn=>btn.addEventListener('click',()=>{currentTab=btn.dataset.tab;renderRules();}));
$('check-form').addEventListener('submit',async e=>{
  e.preventDefault();try{const d=await api('check?domain='+encodeURIComponent($('check-domain').value.trim()));
    $('check-result').className='result '+d.result; $('check-result').textContent=`${d.domain}: ${d.result.toUpperCase()}`;
  }catch(err){$('check-result').className='result';$('check-result').textContent=err.message;}
});
$('get-history').addEventListener('click',async()=>{
  try{const r=await api('history');const t=$('history');t.replaceChildren();
    if(!r.logs_enabled){t.append(el('div','empty','Enable opt-in query history in Quick controls.'));return;}
    if(!r.rows.length){t.append(el('div','empty','No lookups captured yet.'));return;}
    r.rows.forEach(event=>{const row=el('div','event');const left=el('div');left.append(el('div','',event.domain),el('small','',event.client+' · '+when(event.timestamp)));row.append(left,el('span',event.action,event.action));t.append(row);});
  }catch(e){announce(e.message,false);}
});
$('add-device').addEventListener('click',()=>$('device-dialog').showModal());
$('cancel-modal').addEventListener('click',()=>$('device-dialog').close());
$('device-form').addEventListener('submit',async e=>{
  e.preventDefault(); const name=$('device-name').value.trim(); if(!name)return;
  try{credential=await api('clients',{method:'POST',body:{name}});
    $('device-dialog').close();$('device-name').value='';$('private-url').textContent=credential.doh_url;
    $('profile-dialog').showModal();await refresh();announce(name+' created. Save its profile now.');
  }catch(err){announce(err.message,false);}
});
function download(filename,mime,content){
  if(!credential)return;
  const href=URL.createObjectURL(new Blob([content],{type:mime}));
  const a=document.createElement('a');a.href=href;a.download=filename;document.body.append(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(href),2500);
}
$('download-profile').addEventListener('click',()=>download('ClearDNS-iPhone.mobileconfig','application/x-apple-aspen-config',credential?.profile_xml));
$('download-ios27-profile').addEventListener('click',()=>download('ClearDNS-iOS27.mobileconfig','application/x-apple-aspen-config',credential?.profile_ios27_xml));
$('close-profile').addEventListener('click',()=>{$('profile-dialog').close();credential=null;$('private-url').textContent='';});
if(token){refresh().catch(err=>showLogin(err.message));}else showLogin();
