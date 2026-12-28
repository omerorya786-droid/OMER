const C='orya-v14',D='orya-data',A=['./','index.html','manifest.json','icon-192.png','icon-512.png'];
self.addEventListener('install',e=>e.waitUntil(caches.open(C).then(c=>c.addAll(A)).then(()=>self.skipWaiting())));
self.addEventListener('activate',e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==C&&x!==D).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener('fetch',e=>{
  const u=new URL(e.request.url);
  // Only the app's own files are handled. Live security checks (DNS, RDAP, backend) always go to the network.
  if(e.request.method!=='GET'||u.origin!==self.location.origin||u.pathname.startsWith('/api'))return;
  const saved=()=>caches.match(e.request,{ignoreSearch:true}).then(m=>m||(e.request.mode==='navigate'?caches.match('index.html'):null));
  e.respondWith(fetch(e.request).then(r=>{
    if(r.ok){const cp=r.clone();caches.open(C).then(c=>c.put(e.request,cp));return r}
    return saved().then(m=>m||r);
  }).catch(()=>saved().then(m=>m||(e.request.mode==='navigate'?caches.match('index.html'):Response.error()))));
});
/* ---- background link watch (works while the app is closed) ---- */
const rd=async()=>{const r=await (await caches.open(D)).match('watch.json');return r?r.json():{items:[],api:'',alerts:[]}};
const wr=async d=>(await caches.open(D)).put('watch.json',new Response(JSON.stringify(d),{headers:{'content-type':'application/json'}}));
async function swCheck(it,api){
  let danger=!!it.base;
  try{const host=new URL(it.u).hostname,q=s=>fetch('https://'+s+'/dns-query?name='+encodeURIComponent(host)+'&type=A',{headers:{accept:'application/dns-json'}}).then(r=>r.json());
    const [c,s]=await Promise.all([q('cloudflare-dns.com'),q('security.cloudflare-dns.com')]),real=r=>(r.Answer||[]).some(x=>x.type===1&&x.data!=='0.0.0.0');
    if(c.Status===0&&real(c)&&!real(s))danger=true}catch(e){}
  if(api){try{const r=await fetch(api.replace(/\/$/,'')+'/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:it.u,share:true,redirects:false})});
    if(r.ok){const d=await r.json(),vt=(d.providers||{}).vt||{},gs=(d.providers||{}).gsb||{};if((gs.matches&&gs.matches.length)||(vt.status==='ok'&&vt.malicious>=3))danger=true}}catch(e){}}
  return danger}
async function swWatch(){
  const d=await rd();if(!d.items||!d.items.length)return;
  for(const it of d.items){const danger=await swCheck(it,d.api);
    if(danger&&!it.danger){let h=it.u;try{h=new URL(it.u).hostname}catch(e){}
      const m='⚠ '+h;d.alerts=(d.alerts||[]).concat([{t:Date.now(),m:'ORYA: '+h}]);
      try{await self.registration.showNotification('ORYA SCANNER PRO',{body:m,icon:'icon-192.png',badge:'icon-192.png',tag:'w-'+h,data:{url:'./#notif'}})}catch(x){}}
    it.danger=danger;it.t=Date.now()}
  await wr(d)}
self.addEventListener('periodicsync',e=>{if(e.tag==='orya-watch')e.waitUntil(swWatch())});
self.addEventListener('message',e=>{if(e.data==='orya-watch')e.waitUntil(swWatch())});
self.addEventListener('notificationclick',e=>{e.notification.close();
  e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(l=>{
    for(const c of l){if('focus'in c){try{c.navigate('./#notif')}catch(x){}return c.focus()}}
    return self.clients.openWindow('./#notif')}))});
