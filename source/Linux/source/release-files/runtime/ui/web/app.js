'use strict';
(() => {
  const $=id=>document.getElementById(id), NS='http://www.w3.org/2000/svg', L=AppaLibrary;
  const cut=(v,n=2000)=>typeof v==='string'?Array.from(v).slice(0,n).join(''):'';
  const uuid=()=>crypto.randomUUID?.()||'req-'+Date.now().toString(36)+'-'+Math.random().toString(36).slice(2);
  let storage;try{storage=localStorage;}catch{storage={getItem:()=>null,setItem:()=>{throw Error('Storage unavailable');},removeItem:()=>{throw Error('Storage unavailable');}};}
  const repo=new L.Repository(storage);
  if (location.origin === 'https://research.appa.invalid') {
    window.addEventListener('appa-save-passage', event => {
      const {tab,url,text} = event.detail;
      let error = '';
      try { repo.savePassage(url,text); }
      catch (failure) { error = cut(failure.message,400) || 'Could not save this passage.'; }
      void fetch('/native/passage-result', {
        method:'POST', credentials:'omit', headers:{'Content-Type':'application/json'},
        body:JSON.stringify({tab,ok:!error,error})
      }).catch(() => {});
      if (!error) refreshLibrary();
    });
    window.addEventListener('appa-explore-search', event => {
      const query=cut(event.detail?.query,500).trim();
      if(!query)return;
      closeReader(true);
      setView('search',{focus:false});
      $('query').value=query;
      void search(query);
    });
    window.addEventListener('appa-show-saved', event => {
      closeReader(true);
      state.collection = 'all';
      $('saved-filter').value = cut(event.detail?.query,300);
      setView('saved');
      state.scroll.saved = 0;
    });
    window.addEventListener('appa-bookmarks-request', event => {
      const {action, url, offset, requestId} = event.detail;
      const address = L.safeURL(url);
      let error = '';
      if (action === 'save' || action === 'remove') {
        try {
          if (!address?.startsWith('https://')) throw new Error('This address cannot be saved.');
          if (action === 'save') {
            const page = new URL(address);
            const title = page.host + (page.pathname === '/' ? '' : page.pathname);
            repo.save({url:address, title});
          } else {
            if (repo.data.packs.some(pack => pack.url === address)) {
              throw new Error('This link has an offline copy. Manage it in Research.');
            }
            if (repo.data.passages.some(p => p.url === address)) {
              throw new Error('This link has saved passages. Manage it in Research.');
            }
            repo.remove(address);
          }
        } catch (failure) {
          error = cut(failure.message, 400);
        }
        refreshLibrary();
      }
      const links = repo.searchSaved(cut(event.detail.query,300)).filter(item => item.url.startsWith('https://') && item.data_class !== 'private');
      const size = 12;
      const start = Math.min(offset, Math.max(0, Math.ceil(links.length / size) - 1) * size);
      const result = {
        requestId, error, offset:start, total:links.length,
        saved:repo.data.saved.some(item => item.url === address && item.data_class !== 'private'),
        items:links.slice(start, start + size).map(({url, title}) => ({url, title}))
      };
      void fetch('/native/bookmarks-result', {
        method:'POST', credentials:'omit', headers:{'Content-Type':'application/json'}, body:JSON.stringify(result)
      }).catch(() => {});
    });
  }
  const nativeClient=['windows','fedora','desktop','android'].includes(document.documentElement.dataset.appaClient||new URLSearchParams(location.search).get('appa-client'));
  const state={view:'search',settings:'appearance',scroll:{},query:'',mode:'answer',results:[],response:null,snapshot:null,selection:new Set(),active:null,serial:0,reader:null,readerJob:null,readerSerial:0,status:null,session:null,csrf:'',connectors:[],grants:[],sessions:[],collection:'all',editor:null,importPreview:null,importFile:null,importJob:null,installPrompt:null,composing:false,jobNotice:'',scope:'public'};
  const sources=new Map(), readerMemory=new Map();let toastTimer,readerClosing=false;
  const proofKey='appa.session.proof.v1';
  let sessionGeneration=0, searchSubmission=0, expiryTimer;
  function storedProof(){try{return storage.getItem(proofKey)||'';}catch{return '';}}
  // Desktop requests receive short-lived credentials in the main process.
  state.csrf='';
  const wide=matchMedia('(min-width:1120px)');
  function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=String(txt);return n;}
  function icon(name){const n=document.createElementNS(NS,'svg'),u=document.createElementNS(NS,'use');n.setAttribute('aria-hidden','true');u.setAttribute('href','#i-'+name);n.append(u);return n;}
  function action(label,name,cls='small-button',fn){const n=el('button',cls);n.type='button';if(name)n.append(icon(name));n.append(el('span','',label));if(fn)n.addEventListener('click',fn);return n;}
  function externalURL(value){const u=L.safeURL(value);return u&&u.startsWith('https:')?u:null;}
  function domain(url){try{return new URL(url).hostname.replace(/^www\./,'');}catch{return '';}}
  function link(url,label,cls=''){const a=el('a',cls,label);a.href=externalURL(url)||'#';a.target='_blank';a.rel='noopener noreferrer';a.referrerPolicy='no-referrer';return a;}
  function notice(message,title,error=false){const n=el('div','notice'+(error?' error':''));if(title)n.append(el('strong','',title));n.append(el('p','',message));return n;}
  function toast(message,undo=false){clearTimeout(toastTimer);const dialogs=[...document.querySelectorAll('dialog[open]')];(dialogs.at(-1)||document.body).append($('toast'));$('toast-message').textContent=message;$('toast-undo').hidden=!undo;$('toast').hidden=false;toastTimer=setTimeout(()=>$('toast').hidden=true,undo?10000:6000);}
  function localChange(fn,message,undo=false){try{const value=fn();refreshLibrary();if(message)toast(message,undo);return value??true;}catch(error){refreshLibrary();toast(error.message);return false;}}
  function openDialog(id){const d=$(id);if(!d.open){d._returnFocus=document.activeElement;d.showModal();}}
  function editor(title,body,submit,handler){state.editor=handler;$('editor-title').textContent=title;$('editor-body').replaceChildren(...body);$('editor-submit').textContent=submit;$('editor-error').hidden=true;openDialog('editor-dialog');$('editor-body').querySelector('input,select,textarea')?.focus();}
  function inputField(label,value='',id='editor-input'){const wrapper=el('div'),l=el('label','field-label',label),i=el('input','text-field');l.htmlFor=id;i.id=id;i.value=value;i.maxLength=64;i.required=true;wrapper.append(l,i);return wrapper;}
  function selectField(label,values,value,id){const wrapper=el('div'),l=el('label','field-label',label),select=el('select','text-field');l.htmlFor=id;select.id=id;values.forEach(([v,t])=>{const o=el('option','',t);o.value=v;select.append(o);});select.value=value;wrapper.append(l,select);return wrapper;}
  function applyPreferences(){const p=repo.data.preferences;AppaTheme.apply(p);document.querySelectorAll('input[name=theme]').forEach(n=>n.checked=n.value===p.theme);$('welcome-setting').value=p.welcome;$('artwork-setting').value=p.artwork||'refined';$('contrast-setting').checked=p.contrast;$('motion-setting').checked=p.motion==='reduce';$('density-setting').value=p.density;$('reader-size').value=p.readerSize;$('welcome-image').src=p.artwork==='original'?'/icons/appa-original.png':'/icons/appa.svg';$('brand-home').querySelector('img').src=p.artwork==='original'?'/icons/appa-original.png':'/icons/appa-compact.svg';renderOpening();}
  function updatePreference(changes){if(localChange(()=>repo.setPreferences(changes)))applyPreferences();}
  function renderOpening(){const used=!!state.query||!!state.active;const p=repo.data.preferences;const welcome=!used&&(p.welcome==='always'||(p.welcome==='auto'&&!p.visited));$('welcome').hidden=!welcome;$('compact-greeting').hidden=used||welcome;$('home-content').hidden=used;$('results-section').hidden=!used;}
  function hashRoute(){return {explore:'search',search:'search',saved:'saved',history:'history',recent:'history',settings:'settings'}[location.hash.slice(1)];}
  function setView(view,options={}){if(!['search','saved','history','settings'].includes(view))return;state.scroll[state.view]=window.scrollY;state.view=view;document.querySelectorAll('main>.view').forEach(n=>n.hidden=n.id!==view+'-view');document.querySelectorAll('[data-view]').forEach(n=>{const selected=n.dataset.view===view;n.classList.toggle('active',selected);if(selected)n.setAttribute('aria-current','page');else n.removeAttribute('aria-current');});if(view==='saved')renderSaved();if(view==='history')renderHistory();if(view==='settings')renderSettings(state.settings);updateReaderLayout();if(options.push!==false)history.pushState({appaView:view,reader:false},'', '#'+(view==='search'?'explore':view));requestAnimationFrame(()=>{window.scrollTo({top:state.scroll[view]||0,behavior:'instant'});if(options.focus!==false&&view!=='search')$(view+'-title').focus({preventScroll:true});});document.title=(view==='search'?'Appa — Follow your curiosity':({saved:'Saved sources',history:'Recent searches',settings:'Settings'}[view]+' — Appa'));}
  let protectionRead=0;
  async function showProtection(){
    const target=$('protection-details'), summary=$('protection-summary'), generation=++protectionRead;
    summary.textContent='Reading local status…';
    summary.classList.remove('needs-attention');
    target.replaceChildren();
    try{
      const {protection:p}=await bounded('/api/connectors',undefined,5000);
      if(generation!==protectionRead)return;
      const date=stamp=>stamp?new Date(stamp*1000).toISOString().slice(0,16).replace('T',' ')+' UTC':'No date';
      const group=el('div','settings-group');
      function row(label,detail,unavailable=false){
        const line=el('div','setting-row'), info=el('span');
        info.append(el('strong','',label),el('small','',detail));
        if(unavailable)line.classList.add('needs-attention');
        line.append(info);
        group.append(line);
      }
      const missingCount=[p.pages,p.hosts,p.peers].filter(data=>!data.available).length;
      summary.textContent=missingCount===0?'All three regularly refreshed lists are available.':
        missingCount===1?'One protection list is unavailable. See the affected check below.':
        missingCount+' protection lists are unavailable. See the affected checks below.';
      summary.classList.toggle('needs-attention',missingCount>0);
      row('Appa '+p.appa,p.chromium?'Chromium '+p.chromium:'Engine version unavailable');
      for(const [label,data,missing] of [
        ['Phishing pages · PhishTank',p.pages,'Unavailable. Pages that need this check will wait for fresh reports.'],
        ['Phishing hosts · PhishDestroy',p.hosts,'Unavailable. Appa cannot check site names against this list.'],
        ['Reported IP addresses · ShadowWhisperer',p.peers,'Unavailable. Appa cannot check IP addresses against this list.']
      ])row(label,date(data.stamp)+' · '+(data.available?'Available':missing),!data.available);
      row('Ad and analytics hosts · AdAway',p.ads.date+' · '+p.ads.count.toLocaleString()+' exact hosts. Fixed for this release.');
      target.replaceChildren(group,el('p','help-text','Local status at '+date(p.checked)+'. Checking again reads the lists Appa already has.'));
    }catch{
      if(generation===protectionRead){
        summary.classList.add('needs-attention');
        summary.textContent='Appa could not read the local protection status. Try again when Research reconnects.';
      }
    }
  }
  $('refresh-protection')?.addEventListener('click',showProtection);
  $('about-protection')?.addEventListener('click',()=>{settings('protection');});
  function renderSettings(section){state.settings=section;document.querySelectorAll('.settings-panel').forEach(n=>n.hidden=n.id!=='settings-'+section);document.querySelectorAll('[data-settings]').forEach(n=>{if(n.dataset.settings===section)n.setAttribute('aria-current','page');else n.removeAttribute('aria-current');});if(section==='connections')void loadConnections();if(section==='protection')void showProtection();}
  function settings(section='appearance'){state.settings=section;setView('settings');}
  function refreshLibrary(){if(repo.warning){$('storage-warning').hidden=false;$('storage-warning').textContent=repo.warning;}else $('storage-warning').hidden=true;$('saved-count').hidden=!repo.data.saved.length;$('saved-count').textContent=repo.data.saved.length;$('history-toggle').checked=repo.data.historyEnabled;$('library-capacity').textContent=`${repo.data.saved.length} / ${L.LIMITS.saved} saved links · ${repo.data.passages.length} / ${L.LIMITS.passages} passages · ${repo.data.collections.length} / ${L.LIMITS.collections} collections · ${repo.data.packs.length} / ${L.LIMITS.packs} offline copies · ${(repo.data.packs.reduce((sum,p)=>sum+p.bytes,0)/1024).toFixed(0)} / 3072 KiB`;$('undo-library').disabled=!repo.undoState;document.querySelectorAll('[data-save-url]').forEach(n=>updateSaveButton(n,n.dataset.saveUrl));if(state.view==='saved')renderSaved();if(state.view==='history')renderHistory();}
  function sessionDenied(error){
    return (error.status===401 && ['authentication_required','session_expired'].includes(error.code))
      || (error.status===403 && error.code==='csrf_required');
  }
  async function api(path,payload,signal,extra={}){
    const generation=sessionGeneration, pairing=path==='/api/session'&&payload!==undefined;
    const headers={Accept:'application/json'};
    if(payload!==undefined)headers['Content-Type']='application/json';
    if(state.csrf&&!pairing&&path!=='/api/status')headers['X-Appa-CSRF']=state.csrf;
    const response=await fetch(path,{...extra,method:payload===undefined?'GET':'POST',headers,
      body:payload===undefined?undefined:JSON.stringify(payload),signal,mode:'same-origin',
      credentials:'same-origin',redirect:'error',cache:'no-store'});
    let data;
    try{data=await response.json();}catch{throw Error('Appa returned an unreadable response. Check the server connection and try again.');}
    if(generation!==sessionGeneration&&path!=='/api/session/logout')throw new DOMException('The device session changed.','AbortError');
    if(!response.ok){
      const error=new Error(cut(typeof data.error==='string'?data.error:data.error?.message||data.message,800)||'The request could not be completed.');
      error.code=data.code||data.error?.code;error.status=response.status;error.details=data;
      if(generation===sessionGeneration&&!pairing&&state.csrf&&sessionDenied(error))forgetSession();
      throw error;
    }
    return data;
  }
  async function bounded(path,payload,ms=10000){const c=new AbortController(),timer=setTimeout(()=>c.abort(),ms);try{return await api(path,payload,c.signal);}finally{clearTimeout(timer);}}
  function sessionUI(){
    $('settings-session').textContent=state.session?'Local desktop research session':'Reconnect by restarting Appa';
    $('signout').hidden=true;
    $('access-form').hidden=true;
    $('grants-section').hidden=true;
    $('sessions-section').hidden=true;
  }
  function clearTransient(){
    compared=[];
    for(const id of ['passage-pair','passage-list','saved-list'])$(id)?.replaceChildren();
    state.serial++;
    state.readerSerial++;
    for(const job of [state.active,state.readerJob]){
      if(job){clearTimeout(job.timer);job.controller.abort();}
    }
    state.active=null;state.readerJob=null;state.reader=null;readerMemory.clear();
    state.query='';state.results=[];state.discovery=null;state.response=null;state.snapshot=null;state.jobNotice='';
    state.selection.clear();sources.clear();$('source-rules').open=false;fillChoices();state.editor=null;state.scroll={};
    state.importJob?.abort();state.importJob=null;state.importFile=null;state.importPreview=null;
    for(const dialog of document.querySelectorAll('dialog')){
      dialog._returnFocus=null;
      if(dialog.open)dialog.close();
    }
    clearTimeout(toastTimer);$('toast').hidden=true;
    for(const id of ['result-list','answer-container','results-warnings','reader-content',
      'results-context','results-title','query-status','source-count','editor-body','editor-title',
      'editor-error','toast-message','command-list','session-error','connection-error',
      'import-filename','import-error','import-preview','import-summary'])$(id).replaceChildren();
    $('query').value='';$('saved-filter').value='';$('server-token').value='';$('device-name').value='Appa browser';$('command-filter').value='';
    $('reader-title').textContent='Source reader';$('reader-scroll').scrollTop=0;
    $('source-heading').hidden=true;$('answer-selection').hidden=true;
    $('results-context').hidden=true;$('session-error').hidden=true;$('connection-error').hidden=true;
    if(history.state?.reader)history.replaceState({appaView:state.view,reader:false},'', '#'+(state.view==='search'?'explore':state.view));
    searchingUI();selectionUI();updateReaderLayout();renderOpening();
    if(state.view==='saved')renderSaved();
  }
  function changeSession(proof){
    clearTimeout(expiryTimer);sessionGeneration++;
    state.session=null;state.csrf=proof;state.connectors=[];state.grants=[];state.sessions=[];
    clearTransient();sessionUI();renderConnections();
  }
  function forgetSession(){
    const previous=state.csrf;
    try{if(storage.getItem(proofKey)===previous)storage.removeItem(proofKey);}catch{}
    const current=storedProof();
    changeSession(current===previous?'':current);
    if(state.csrf)void recheckSession();
  }
  function acceptSession(session){
    if(state.session&&state.session.session_id!==session.session_id)changeSession(state.csrf);
    state.session=session;clearTimeout(expiryTimer);
    const delay=session.expires_at*1000-Date.now();
    if(Number.isFinite(delay))expiryTimer=setTimeout(forgetSession,Math.max(0,delay));
    sessionUI();
  }
  async function getSession(){
    const generation=sessionGeneration;
    try{const r=await bounded('/api/session');if(generation===sessionGeneration)acceptSession(r.session);}
    catch(error){if(!sessionDenied(error)&&error.name!=='AbortError')throw error;}
  }
  async function recheckSession(){try{await getSession();}catch{/* A network failure does not invalidate a session. */}}
  async function exchangeSession(token='',scope='search',device='Appa browser'){
    const r=await bounded('/api/session',{owner_token:token,scope,device_name:device},15000);
    changeSession(r.csrf_token);
    try{storage.setItem(proofKey,r.csrf_token);}catch{/* Keep the proof only in this page. */}
    try{sessionStorage.removeItem('appa.access.session');}catch{}
    acceptSession(r.session);await loadConnections();return r;
  }
  async function refreshStatus(){try{const r=await bounded('/api/status');const oldCap=maxSources();state.status=r;if(maxSources()!==oldCap)fillChoices();$('connection-label').textContent='Appa reachable';$('connection-button').classList.add('reachable');$('connection-button').classList.remove('disconnected');$('settings-service').textContent='Responded just now';$('settings-provider').textContent=cut(r.search_provider,100)||'Not configured';$('settings-model').textContent=r.ai?.configured?(cut(r.ai.model,100)||'Configured')+' · untested':'Not configured';$('settings-version').textContent=cut(r.version,40)||'—';$('model-help').textContent=r.ai?.configured?'Configuration is not an inference test. Answer requests use the configured model after source discovery.':'Answer can show source excerpts. A generated summary requires a model configured on the server.';$('connection-error').hidden=true;return r;}catch(error){state.status=null;$('connection-label').textContent=navigator.onLine?'Appa unavailable':'Offline';$('connection-button').classList.remove('reachable');$('connection-button').classList.add('disconnected');$('settings-service').textContent='Could not reach the service';$('connection-error').hidden=false;$('connection-error').textContent=error.name==='AbortError'?'Appa did not respond in time.':error.message;return null;}}
  async function initializeSession(){
    sessionUI();
    await refreshStatus();
    try{await getSession();await loadConnections();}
    catch(error){$('connection-error').hidden=false;$('connection-error').textContent=error.message;}
  }
  async function loadConnections(){if(!state.session)return;const generation=sessionGeneration;const calls=await Promise.allSettled([bounded('/api/connectors'),bounded('/api/grants'),state.session.scope==='owner'?bounded('/api/sessions'):Promise.resolve({sessions:[]})]);if(generation!==sessionGeneration)return;if(calls[0].status==='fulfilled'){const r=calls[0].value;state.connectors=Array.isArray(r)?r:r.connectors||r.catalog||[];}if(calls[1].status==='fulfilled'){const r=calls[1].value;state.grants=Array.isArray(r)?r:r.grants||[];}if(calls[2].status==='fulfilled'){const r=calls[2].value;state.sessions=Array.isArray(r)?r:r.sessions||[];}renderConnections();}
  function renderConnections(){const selected=$('connector-select').value;const catalog=state.connectors.length?state.connectors:[{id:'public',label:'Public web',kind:'public',requires_grant:false}];const offline=el('option','','Offline library');offline.value='offline-library';$('connector-select').replaceChildren(...catalog.map(c=>{const o=el('option','',c.label||c.id);o.value=c.id;return o;}),offline);if(selected==='offline-library'||catalog.some(c=>c.id===selected))$('connector-select').value=selected;state.scope=$('connector-select').value;updateSearchOptions();$('connector-catalog').replaceChildren(...catalog.map(c=>{const card=el('article','connection-card');card.append(el('h4','',c.label||c.id),el('p','',c.kind==='files'?'Owner-selected local files':c.kind||'Search provider'),el('p','meta',c.requires_grant?'Requires explicit search and read permissions.':'Available through the public retrieval boundary.'));const options=c.grant_options||c.allowed_grants||c.permissions||[];if(options.length&&state.session?.scope==='owner'){const row=el('div','button-row');options.forEach(option=>{if(!option.capability||!option.resource||!option.recipient)return;const has=option.authorized===true||state.grants.some(g=>g.active!==false&&!g.revoked_at&&g.capability===option.capability&&g.resource===option.resource&&g.recipient===option.recipient);const button=action(has?'Permission active':'Allow '+option.capability.replace('_',' '),null,'small-button',()=>grantPermission(option,c.label||c.id));button.disabled=has;row.append(button);});card.append(row);}return card;}));$('grant-list').replaceChildren();if(!state.grants.length)$('grant-list').append(el('p','help-text','No standing private-source permissions.'));state.grants.filter(g=>!g.revoked_at&&g.active!==false).forEach(g=>{const row=el('div','grant-row'),info=el('div');info.append(el('strong','',g.capability+' · '+g.resource),el('small','',g.recipient+' · '+(g.scope||'device')));row.append(info,action('Revoke',null,'small-button',()=>confirmAction('Revoke this permission?',`New ${g.capability} operations for ${g.resource} will require a new grant. Already transmitted data cannot be recalled.`,'Revoke',async()=>{await api('/api/grants/revoke',{grant_id:g.grant_id||g.id});await loadConnections();toast('Permission revoked.');})));$('grant-list').append(row);});$('session-list').replaceChildren(...state.sessions.map(s=>{const row=el('div','session-row'),info=el('div');info.append(el('strong','',s.device_name||'Appa device'),el('small','',`${s.scope} · ${s.session_id===state.session?.session_id?'This session':'Connected session'}`));row.append(info,action('Revoke',null,'small-button',()=>confirmAction('Revoke this session?','This device will need to connect again.','Revoke',async()=>{await api('/api/sessions/revoke',{session_id:s.session_id});if(s.session_id===state.session?.session_id)forgetSession();await loadConnections();toast('Session revoked.');})));return row;}));}
  function grantPermission(option,label){const scope=selectField('Who can use this grant',[['device','This device'],['owner','This owner’s devices']],'device','grant-scope');editor('Allow '+option.capability.replace('_',' ')+'?', [el('p','help-text',`${label}\nResource: ${option.resource}\nRecipient: ${option.recipient}`),scope], 'Authorize',async()=>{await api('/api/grants',{capability:option.capability,resource:option.resource,recipient:option.recipient,scope:$('grant-scope').value});await loadConnections();toast('Permission saved. Authorized work can continue.');});}
  function confirmAction(title,message,label,fn){editor(title,[el('p','',message)],label,fn);}
  async function cancelJob(id){try{return await bounded('/api/cancel',{request_id:id},5000);}catch{return null;}}
  function searchingUI(){const active=!!state.active;$('search-submit').hidden=active;$('search-stop').hidden=!active;$('answer-selected').disabled=active||!state.selection.size;$('result-list').setAttribute('aria-busy',String(state.active?.phase==='discover'));}
  function stopSearch(show=true){const active=state.active;if(!active)return;state.serial++;state.active=null;active.controller.abort();clearTimeout(active.timer);void cancelJob(active.id);searchingUI();if(show){$('query-status').textContent=active.phase==='answer'?'Answer stopped. Your discovered sources remain available.':'Search stopped. Previous sources remain available.';if(active.phase==='answer'){$('answer-container').replaceChildren(notice('The answer request stopped. A separate model service may continue work until its own deadline.','Sources remain available'));}else if(!state.results.length)$('result-list').replaceChildren();}renderOpening();}
  function startJob(phase,serial){const id=uuid(),controller=new AbortController();const job={id,controller,phase,serial,timedOut:false,timer:null};job.timer=setTimeout(()=>{if(state.active===job){job.timedOut=true;controller.abort();void cancelJob(id);}},phase==='answer'?180000:90000);state.active=job;searchingUI();return job;}
  function finishJob(job){clearTimeout(job.timer);if(state.active===job){state.active=null;searchingUI();}}
  function normalizeResults(response){const seen=new Set();return (Array.isArray(response.results)?response.results:[]).slice(0,100).filter(r=>{const url=L.safeURL(r?.url);if(!url||seen.has(url))return false;seen.add(url);return true;}).map((r,i)=>({...r,id:String(r.id||'S'+(i+1)),url:L.safeURL(r.url),title:cut(r.title,500)||r.display_url||domain(r.url),snippet:cut(r.snippet||r.content,4000),domain:r.url.startsWith('appa-file:')?cut(r.display_url,500)||domain(r.url):domain(r.url),engines:Array.isArray(r.engines)?r.engines.slice(0,5).map(e=>cut(e,40)):[],snapshot_id:response.snapshot_id}));}
  // Explore rules stay separate from portable library data and request payloads.
  const sourceKey='appa.explore.source-choices.v1';
  const sourceDefaults={limit:3,include:'',exclude:'',match:'any'};
  function maxSources(){
    const cap=Number(state.status?.max_answer_sources);
    return Number.isInteger(cap)&&cap>0?Math.min(12,cap):12;
  }
  function readChoices(){
    try{
      const raw=JSON.parse(storage.getItem(sourceKey));
      return {limit:Number.isInteger(raw.limit)&&raw.limit>=1&&raw.limit<=12?raw.limit:3,
        include:cut(raw.include,360),exclude:cut(raw.exclude,360),match:raw.match==='all'?'all':'any'};
    }catch{return {...sourceDefaults};}
  }
  let choices=readChoices(), manual=false, matchCount=0;
  const fold=text=>String(text||'').normalize('NFKC').toLowerCase()
    .replace(/[’‘]/gu,"'").replace(/[\s\p{Pd}]+/gu,' ').trim();
  function terms(value){
    return [...new Set(value.split(/[,，]/u).map(t=>fold(t).replace(/^["“](.*)["”]$/u,'$1').trim()).filter(Boolean))];
  }
  function termTest(term){
    // Treat user input as literal text, including punctuation such as C++.
    // Scripts without spaces can match a phrase inside a longer run.
    const edge=c=>/[\p{L}\p{M}\p{N}]/u.test(c)&&!/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}]/u.test(c);
    const literal=term.replace(/[.*+?^${}()|[\]\\]/gu,'\\$&');
    const chars=Array.from(term);
    const pattern=new RegExp((edge(chars[0])?'(?:^|[^\\p{L}\\p{M}\\p{N}])':'')+literal+
      (edge(chars[chars.length-1])?'(?:$|[^\\p{L}\\p{M}\\p{N}])':''),'u');
    return fields=>fields.some(field=>pattern.test(field));
  }
  function automaticPicks(results,rule,cap){
    const include=terms(rule.include).map(termTest),exclude=terms(rule.exclude).map(termTest);
    const ranked=[];
    for(const source of results){
      const fields=[source.title,source.snippet,source.domain].map(fold);
      if(exclude.some(test=>test(fields)))continue;
      const hits=include.filter(test=>test(fields)).length;
      if(include.length&&(rule.match==='all'?hits!==include.length:!hits))continue;
      ranked.push({id:source.id,hits});
    }
    // Stable ties keep discovery order. Never pad a sparse match with unrelated results.
    ranked.sort((a,b)=>b.hits-a.hits);
    return {ids:ranked.slice(0,Math.min(rule.limit,cap)).map(item=>item.id),count:ranked.length};
  }
  function pickAutomatically(){
    // Match exactly the discovery text shown on cards, even after an answer returns fuller evidence.
    const picks=automaticPicks(normalizeResults(state.discovery),choices,maxSources());
    state.selection=new Set(picks.ids);
    matchCount=picks.count;
    manual=false;
    $('only-picks').checked=false;
  }
  function describeChoices(){
    const parts=['Up to '+Math.min(choices.limit,maxSources())];
    const inc=terms(choices.include).length,exc=terms(choices.exclude).length;
    if(inc)parts.push(inc===1?'1 topic':(choices.match==='all'?'Match all ':'Match any of ')+inc+' topics');
    if(exc)parts.push(exc+' excluded');
    $('source-summary').textContent=parts.join(' · ');
  }
  function fillChoices(){
    const select=$('source-limit');
    select.replaceChildren();
    for(let n=1;n<=maxSources();n++)select.add(new Option(n+(n===1?' source':' sources'),String(n)));
    select.value=String(Math.min(choices.limit,maxSources()));
    $('source-include').value=choices.include;
    $('source-exclude').value=choices.exclude;
    $('source-match').value=choices.match;
    $('source-feedback').textContent='';
    describeChoices();
  }
  function draftChoices(){
    return {limit:Number($('source-limit').value),include:$('source-include').value.trim(),
      exclude:$('source-exclude').value.trim(),match:$('source-match').value};
  }
  function invalidateAnswer(){
    if(state.active?.phase==='answer')stopSearch(false);
    $('answer-container').replaceChildren();
    renderWarnings(state.discovery?.warnings);
    $('query-status').textContent=state.selection.size?'Ready to answer from your selection.':'Choose a source below or adjust Source choices.';
  }
  function applyChoices(next,{remember=true,reset=false,reselect=true}={}){
    choices=next;
    let feedback=reset?'Default choices restored.':'Choices applied.';
    if(remember){
      try{
        if(reset)storage.removeItem(sourceKey);
        else storage.setItem(sourceKey,JSON.stringify(choices));
      }catch{
        feedback='Applied here only. Appa could not update the choices saved on this device.';
        toast(feedback);
      }
    }
    fillChoices();
    if(reselect&&state.snapshot&&state.mode==='answer'&&state.results.length){
      pickAutomatically();
      invalidateAnswer();
      selectionUI();
      feedback+=state.selection.size?' Choose Answer from selected sources below.':' No matches. Adjust your choices or select sources manually.';
    }
    $('source-feedback').textContent=feedback;
  }
  $('source-form').addEventListener('submit',event=>{event.preventDefault();applyChoices(draftChoices());});
  $('source-form').addEventListener('input',()=>{$('source-feedback').textContent='Apply to these results, or search to use these choices.';});
  $('source-reset').addEventListener('click',()=>applyChoices({...sourceDefaults},{reset:true}));
  $('only-picks').addEventListener('change',selectionUI);
  fillChoices();
  function clearSearchResults(){
    stopSearch(false);
    state.query='';state.discovery=null;state.response=null;state.snapshot=null;state.results=[];
    state.selection.clear();sources.clear();
    $('result-list').replaceChildren();$('answer-container').replaceChildren();
    $('answer-selection').hidden=true;
    renderOpening();
  }
  function prepareOfflineSearch(){
    clearSearchResults();
    cancelReaderJob();
    state.readerSerial++;
    if(state.reader){state.reader.open=false;updateReaderLayout();}
  }
  function updateSearchOptions(){
    const offline=$('connector-select').value==='offline-library';
    document.querySelectorAll('[name=search-mode]').forEach(input=>{input.disabled=offline;});
    const mode=document.querySelector('[name=search-mode]:checked').value;
    $('source-rules').hidden=offline||mode!=='answer';
    $('search-note').textContent=offline?'Search saved links and kept article text on this device.':
      mode==='web'?'Find source links without requesting an answer.':'Appa picks sources for each answer. You can change the selection.';
  }
  async function search(query,options={}){
    query=cut(query.trim(),500);
    if(!query)return $('query').focus();
    const attempt=++searchSubmission;
    const connector=options.connector||$('connector-select').value||'public';
    if(connector==='offline-library'){
      prepareOfflineSearch();
      state.collection='all';
      $('saved-filter').value=query;
      setView('saved');
      return;
    }
    const generation=sessionGeneration;await sessionReady;
    if(attempt!==searchSubmission)return;
    if(generation!==sessionGeneration||!state.session){if(!state.session)settings('connections');return;}if(state.active)stopSearch(false);const serial=++state.serial;const mode=options.mode||document.querySelector('[name=search-mode]:checked').value;state.mode=mode;document.querySelectorAll('[name=search-mode]').forEach(n=>n.checked=n.value===mode);if([...$('connector-select').options].some(o=>o.value===connector))$('connector-select').value=connector;updateSearchOptions();state.query=query;state.scope=connector;state.discovery=null;state.snapshot=null;
    if(mode==='answer'&&JSON.stringify(draftChoices())!==JSON.stringify({...choices,limit:Math.min(choices.limit,maxSources())})){
      applyChoices(draftChoices(),{reselect:false});
    }
    $('only-picks').checked=false;
    selectionUI();
    setView('search',{focus:false});$('query').value=query;renderOpening();$('results-title').textContent=query;$('results-context').hidden=!state.results.length;$('results-context').textContent=state.results.length?`Previous sources for “${state.response?.query||'your earlier search'}” remain visible while discovery runs.`:'';$('results-warnings').replaceChildren();$('answer-container').replaceChildren();$('answer-selection').hidden=true;$('query-status').replaceChildren(el('span','spinner'),el('span','','Discovering sources…'));if(!state.results.length)$('result-list').replaceChildren(notice('Appa is contacting the selected source service. You can stop this request.'));try{repo.recordQuery(query,mode,connector);if(!repo.data.preferences.visited)repo.setPreferences({visited:true});}catch(error){toast(error.message);}const job=startJob('discover',serial);try{const r=await api('/api/discover',{query,limit:24,connector_id:connector,request_id:job.id},job.controller.signal);if(serial!==state.serial)return;state.discovery=r;state.response=r;state.snapshot=r.snapshot_id;state.results=normalizeResults(r);pickAutomatically();$('source-feedback').textContent='';$('results-context').hidden=true;renderResults();finishJob(job);if(mode==='answer'&&state.selection.size&&state.snapshot)await answerFromSelected(serial);
    else {
      if(mode==='answer'&&state.results.length&&!state.selection.size)$('query-status').textContent='No sources matched your choices. Adjust them or select sources below.';
      $('results-title').focus({preventScroll:true});
    }}catch(error){if(serial!==state.serial)return;$('query-status').textContent=job.timedOut?'Discovery reached its time limit.':'Search could not finish.';$('results-warnings').replaceChildren(errorNotice(job.timedOut?'Try again or inspect the selected connection.':error.message,()=>search(query,{mode,connector})));if(!state.results.length)$('result-list').replaceChildren();}finally{finishJob(job);}}
  function errorNotice(message,retry){const n=notice(message,'A connection needs attention',true);if(retry)n.append(action('Retry', 'arrow','small-button',retry));n.append(action('Connections',null,'text-button',()=>settings('connections')));return n;}
  function preservePosition(fn){const anchor=[...document.querySelectorAll('#result-list .source-card')].find(n=>n.getBoundingClientRect().bottom>0);const y=anchor?.getBoundingClientRect().top;fn();if(anchor?.isConnected)requestAnimationFrame(()=>window.scrollBy({top:anchor.getBoundingClientRect().top-y,behavior:'instant'}));}
  async function answerFromSelected(serial=state.serial){if($('connector-select').value==='offline-library'||!state.snapshot||!state.selection.size)return;const snapshot=state.snapshot;const selected=[...state.selection];if(state.active)stopSearch(false);serial=state.serial;const job=startJob('answer',serial);$('query-status').textContent=`${state.results.length} sources ready. Preparing an answer from ${selected.length}.`;preservePosition(()=>$('answer-container').replaceChildren(notice('Your source links are ready to inspect while Appa reads the selected evidence.','Preparing an answer')));try{const r=await api('/api/answer',{snapshot_id:snapshot,source_ids:selected,request_id:job.id},job.controller.signal);if(serial!==state.serial||snapshot!==state.snapshot||r.snapshot_id!==snapshot)return;const updates=new Map(normalizeResults(r).map(s=>[s.id,s]));state.results=state.results.map(s=>updates.has(s.id)?{...s,...updates.get(s.id)}:s);state.response={...state.response,...r};state.results.forEach(s=>{const n=sources.get(s.id);if(n)n.querySelector('.source-evidence').textContent=evidenceLabel(s);});preservePosition(()=>renderAnswer(r.answer,r.evidence||[]));$('query-status').textContent=`${state.results.length} sources · ${r.answer?.mode==='model'?'AI summary ready':r.answer?.mode==='extractive'?'Source excerpts ready':'Sources available without a summary'}`;renderWarnings(r.warnings);}catch(error){if(serial!==state.serial)return;const expired=['snapshot_expired','snapshot_not_found'].includes(error.code);preservePosition(()=>{const n=notice(job.timedOut?'The answer reached its time limit. Your source links remain available.':error.message,'Sources remain available',true);n.append(action(expired?'Refresh discovery':'Retry answer',null,'small-button',()=>expired?search(state.query):answerFromSelected()));n.append(action('Connections',null,'text-button',()=>settings('connections')));$('answer-container').replaceChildren(n);});$('query-status').textContent='Answer could not finish. Discovered links are still available.';}finally{finishJob(job);}}
  function renderWarnings(warnings){$('results-warnings').replaceChildren();(Array.isArray(warnings)?warnings:[]).slice(0,5).forEach(w=>{const message=typeof w==='string'?w:w?.message;if(message)$('results-warnings').append(notice(cut(message,1200)));});}
  function renderResults(){sources.clear();$('result-list').replaceChildren();state.results.forEach((s,i)=>{const card=sourceCard(s,i,false);card.id='source-'+i;sources.set(s.id,card);$('result-list').append(card);});renderWarnings(state.response?.warnings);$('source-heading').hidden=!state.results.length;$('source-count').textContent=`${state.results.length} sources`;$('answer-selection').hidden=state.mode!=='answer'||!state.results.length;selectionUI();const unavailable=state.response?.providers?.length&&state.response.providers.every(p=>p.status==='unavailable');$('query-status').textContent=unavailable?'Search could not reach its providers.':`${state.results.length} source${state.results.length===1?'':'s'} ready`+ (state.response?.search_scope==='encyclopedia'?' · Encyclopedia scope':'');if(!state.results.length){const n=el('div','empty-result');n.append(el('h2','',unavailable?'Search services are unavailable':'No sources found'),el('p','',unavailable?'Check the Appa server’s connection and configured source service, then try again.':'Try a more specific phrase, or choose another source collection.'));n.append(action('Retry this search','arrow','small-button',()=>search(state.query)));if(unavailable)n.append(action('Connections',null,'text-button',()=>settings('connections')));$('result-list').append(n);}}
  function evidenceLabel(source){return source.evidence==='read'?'Page fetched':source.data_class==='private'?'Private source match':'Search snippet';}
  function selectionUI(){
    const size=state.selection.size;
    const filtered=terms(choices.include).length||terms(choices.exclude).length;
    const prefix=filtered&&!manual?(matchCount?matchCount+' matching · ':'No matches. Choose manually or change Source choices. '):'';
    $('selection-count').textContent=prefix+size+' of '+maxSources()+' selected'+(manual?' manually':'');
    $('answer-selected').disabled=!!state.active||!state.snapshot||!size;
    const only=$('only-picks');
    if(!size)only.checked=false;
    only.disabled=!size;
    document.querySelectorAll('[data-select-source]').forEach(n=>{
      n.checked=state.selection.has(n.dataset.selectSource);
      n.disabled=!state.snapshot;
      n.closest('.source-card').hidden=only.checked&&!n.checked;
    });
  }
  function sourceCard(source,index,savedView){const card=el('article','source-card');card.dataset.sourceUrl=source.url;if(state.reader?.source.url===source.url&&state.reader.open)card.classList.add('selected-source');const top=el('div','source-top');top.append(el('span','source-monogram',source.domain?.charAt(0)||'S'),el('span','source-domain',source.domain||domain(source.url)),el('span','source-rank',savedView?(repo.collection(source.collectionId)?.name||'Reading list'):String(index+1).padStart(2,'0')));
    const heading=el('h3','source-title');
    const pack=repo.pack(source.url);
    if(savedView){
      if(pack)heading.append(action(source.title,null,'',()=>openReader(source,document.activeElement,{offlineOnly:true})));
      else heading.textContent=source.title;
    }else if(externalURL(source.url))heading.append(link(source.url,source.title));
    else heading.append(action(source.title,null,'',()=>openReader(source)));
    const snippet=el('p','source-snippet',source.snippet||'Open this source to inspect its content.');
    const footer=el('div','source-footer'),buttons=el('div','source-actions');
    let readLabel='Read', readContext={};
    if(savedView){
      if(pack){
        readLabel='Read offline copy';readContext={offlineOnly:true};
      }else{
        readLabel=source.url.startsWith('appa-file:')?'Read from folder':'Read online';
        readContext={forceRefresh:true};
      }
    }
    const read=action(readLabel,'book','source-action',()=>openReader(source,read,readContext));
    read.setAttribute('aria-label',readLabel+' '+source.title);
    const save=action('Save','bookmark','source-action',()=>toggleSaved(source));save.dataset.saveUrl=source.url;updateSaveButton(save,source.url);buttons.append(read,save);if(savedView)buttons.append(action('Move','folder','source-action',()=>moveSource(source)));footer.append(buttons,el('span','source-evidence',pack?(pack.provenance==='imported_unverified'?'Imported copy · unverified':'Offline copy available'):savedView?'Saved link metadata':evidenceLabel(source)));card.append(top,heading,snippet,footer);if(!savedView&&state.mode==='answer'){const label=el('label','source-select'),check=el('input');check.type='checkbox';check.dataset.selectSource=source.id;check.checked=state.selection.has(source.id);check.addEventListener('change',()=>{if(check.checked&&state.selection.size>=maxSources()){check.checked=false;toast(`Choose up to ${maxSources()} sources. Unselect one before adding another.`);return;}if(!state.snapshot)return;
      if(check.checked)state.selection.add(source.id);else state.selection.delete(source.id);
      manual=true;
      $('source-feedback').textContent='';
      invalidateAnswer();
      selectionUI();
      if(card.hidden)$('only-picks').focus();});label.append(check,el('span','','Use in answer'));card.append(label);}return card;}
  function updateSaveButton(button,url){const saved=repo.data.saved.some(s=>s.url===url);button.replaceChildren(icon(saved?'check':'bookmark'),el('span','',saved?'Saved':'Save'));button.classList.toggle('saved',saved);button.setAttribute('aria-pressed',String(saved));button.setAttribute('aria-label',saved?'Remove this saved source':'Save this source');}
  function toggleSaved(source){const exists=repo.data.saved.some(s=>s.url===source.url);if(exists && repo.data.passages.some(p=>p.url===source.url)){
      confirmAction('Remove source and its passages?','All passages, notes and offline copies for this link will be removed.','Remove source',()=>{
        repo.remove(source.url);refreshLibrary();toast('Source removed.',true);
      });
    }else if(exists)localChange(()=>repo.remove(source.url),'Source removed. You can undo this change.',true);else{const col=repo.collection(state.collection)||repo.collection(L.DEFAULT);localChange(()=>repo.save(source,col.id),'Saved to '+col.name+'.',true);}}
  function citationRow(ids,evidence=[],passageIDs){const row=el('div','citation-row');row.setAttribute('aria-label','Supporting sources');[...new Set(ids.map(String))].forEach(id=>{const source=state.results.find(s=>s.id===id);if(!source)return;const number=state.results.indexOf(source)+1;const b=action(`${number} · ${source.domain}`,null,'citation-link',()=>{const card=sources.get(id);if(card){card.classList.add('highlight');setTimeout(()=>card.classList.remove('highlight'),1600);}openReader(source,b,{evidence:evidence.find(e=>String(e.source_id)===id),passageIDs});});row.append(b);});return row;}
  function renderAnswer(answer,evidence){$('answer-container').replaceChildren();if(!answer||!['model','extractive','unavailable'].includes(answer.mode)){return $('answer-container').append(notice('The server did not provide a supported answer. Your source links remain available.','Sources without a summary'));}if(answer.mode==='unavailable'){return $('answer-container').append(notice(cut(answer.text,2000)||'No readable evidence was available for a summary.','Sources without a summary'));}const card=el('article','answer-card'),heading=el('div','answer-heading');heading.append(el('h2','',answer.mode==='model'?'An answer, with sources':'From the sources'),el('span','answer-label',answer.mode==='model'?'AI summary':'Source excerpts'));card.append(heading);const body=el('div','answer-text');const claims=Array.isArray(answer.claims)?answer.claims.slice(0,50):[];if(claims.length){claims.forEach(c=>{if(!c.text)return;const group=el('section','answer-claim');group.append(el('p','',cut(c.text,6000)),citationRow(Array.isArray(c.source_ids)?c.source_ids:[],evidence,c.passage_ids));body.append(group);});}else{cut(answer.text,30000).split(/\n\s*\n/).filter(Boolean).forEach(p=>body.append(el('p','',p)));body.append(citationRow(Array.isArray(answer.citations)?answer.citations:[],evidence));}card.append(body);card.append(el('p','answer-footnote',(answer.evidence_basis==='fetched_pages'?'Based on fetched source passages.':'Based on discovery snippets; complete sources may provide more context.')+(answer.mode==='model'?' Source identifiers were checked; that does not certify every claim.':' These are excerpts, not a generated AI answer.')));if(answer.model){const details=el('details','evidence-detail');details.append(el('summary','','Answer details'),el('p','','Configured model: '+cut(answer.model,160)));card.append(details);} $('answer-container').append(card);}
  let compared=[];
  function selectedPassages(){
    return compared.map(id=>repo.data.passages.find(p=>p.id===id)).filter(Boolean);
  }
  function sharePassages(items){
    if(!items.length)return;
    const field=el('textarea');field.id='passage-export';field.spellcheck=false;
    const label=el('label','','Text to share');
    const help=el('p','help-text','Remove private details from addresses and notes here. Your saved copies stay unchanged.');
    help.id='export-help';field.setAttribute('aria-describedby',help.id);
    field.dir='auto';field.autocomplete='off';
    label.htmlFor=field.id;
    const indent=text=>text.split(/\r\n?|\n/).map(line=>'> '+line).join('\n');
    field.value=items.map(p=>{
      const source=p.imported?'Imported passage (source and date unverified)':'Saved copy';
      const lines=[source,new Date(p.at).toISOString(),p.url,'',indent(p.text)];
      if(p.note)lines.push('',p.importedNote?'Imported note':'My note',indent(p.note));
      return lines.join('\n');
    }).join('\n\n----------\n\n');
    const copy=action('Copy text',null,'small-button',async()=>{
      try{await navigator.clipboard.writeText(field.value);toast('Copied.');}
      catch{
        if(!field.isConnected)return;
        field.focus();field.select();
        toast('Text selected. Press Ctrl+C to copy.');
      }
    });
    editor('Export plain text',[label,help,field,copy],
      'Save text file',()=>{
        if(!field.value.trim())throw Error('Enter some text to save.');
        downloadText('appa-passages.txt',field.value,'text/plain');
      });
  }
  function noteEditor(p){
    const field=el('textarea');field.id='passage-note';field.value=p.note;field.dir='auto';field.spellcheck=false;
    const label=el('label','','Personal note · Up to 4,000 characters. Clear the field to remove the note.');
    label.htmlFor=field.id;
    editor(p.note?'Edit note':'Add note',[label,field],'Save note',()=>{
      const current=repo.data.passages.find(item=>item.id===p.id);
      if(!current||current.note!==p.note)throw Error('This passage changed. Copy your draft before reopening it.');
      repo.editPassage(p.id,field.value);refreshLibrary();
      $('editor-dialog')._returnFocus=$('note-'+p.id)||$('saved-filter');
      toast(field.value?'Note saved.':'Note removed.',true);
    });
  }
  function passageCard(p){
    const card=el('article','passage-card');
    const title=el('h3','',new URL(p.url).host);
    title.id='passage-source-'+p.id;card.setAttribute('aria-labelledby',title.id);
    const stamp=el('time','',new Date(p.at).toLocaleString());
    stamp.dateTime=new Date(p.at).toISOString();stamp.title=stamp.dateTime;
    const meta=el('p','meta',p.imported?'Imported copy · Source and date unverified · ':'Saved copy · ');
    meta.append(stamp);
    const address=link(p.url,p.url,'passage-address');
    address.title=p.url;address.dir='ltr';
    const quote=el('blockquote','passage-quote',p.text);quote.dir='auto';
    quote.id='passage-text-'+p.id;
    card.append(title,meta,address,quote);
    if(p.note){
      const note=el('p','passage-note',p.note);note.dir='auto';
      card.append(el('strong','',p.importedNote?'Imported note':'Your note'),note);
    }
    const controls=el('div','passage-actions');
    const selected=compared.includes(p.id);
    const compare=action(selected?'Remove from comparison':'Compare',null,'small-button',()=>{
      compared=selected?compared.filter(id=>id!==p.id):[...compared,p.id];
      renderSaved();
      ($('compare-'+p.id)||$('saved-filter')).focus();
    });
    compare.id='compare-'+p.id;
    compare.setAttribute('aria-pressed',String(selected));
    compare.disabled=!selected&&compared.length>=2;
    if(compare.disabled)compare.title='Remove one passage from the comparison first.';
    const edit=action(p.note?'Edit note':'Add note',null,'small-button',()=>noteEditor(p));
    edit.id='note-'+p.id;
    controls.append(compare,edit,action('Export passage',null,'small-button',()=>sharePassages([p])),
      link(p.url,'Open current page','text-button'),
      action('Delete passage',null,'text-button danger-text',()=>{
        localChange(()=>repo.removePassage(p.id),'Passage removed. The link stays saved.',true);
        ($('passages').hidden?$('saved-filter'):$('passage-heading')).focus();
      }));
    const context=el('span','passage-context',new URL(p.url).host+' · '+cut(p.text,80));
    context.id='passage-context-'+p.id;
    context.hidden=true;
    for(const button of controls.children)button.setAttribute('aria-describedby',context.id);
    card.append(context);
    card.append(controls);
    return card;
  }
  function renderPassages(rows,filter){
    if(!$('passages'))return;
    const pair=selectedPassages();
    compared=pair.map(p=>p.id);
    const sources=new Map(rows.map(s=>[s.url,s]));
    const terms=filter.toLocaleLowerCase().split(/\s+/).filter(Boolean);
    const rest=repo.data.passages.filter(p=>{
      const s=sources.get(p.url);
      if(!s||compared.includes(p.id))return false;
      if(!terms.length)return true;
      const haystack=[s.title,s.url,s.domain,s.snippet,p.text,p.note].join(' ').toLocaleLowerCase();
      return terms.every(term=>haystack.includes(term));
    });
    $('passages').hidden=!pair.length&&!rest.length;
    $('clear-comparison').hidden=$('share-passages').hidden=!pair.length;
    $('passage-heading').textContent=['Passages','Choose another passage to compare','Comparing saved copies'][pair.length];
    const help=$('comparison-help');
    if(help){
      help.hidden=pair.length!==1;
      help.textContent=pair.length===1
        ? repo.data.passages.length===1
          ? 'Save another passage in Live Web, then choose Compare on it.'
          : 'This copy stays here while you search. Choose Compare on a second passage to see them together.'
        : '';
    }
    $('passage-pair').replaceChildren(...pair.map(passageCard));
    $('passage-list').replaceChildren(...rest.map(passageCard));
  }
  $('share-passages')?.addEventListener('click',()=>sharePassages(selectedPassages()));
  $('clear-comparison')?.addEventListener('click',()=>{
    compared=[];renderSaved();($('passages').hidden?$('saved-filter'):$('passage-heading')).focus();
  });
  function renderSaved(){
    if(state.collection!=='all'&&!repo.collection(state.collection))state.collection='all';
    const collections=$('collection-filters');
    collections.replaceChildren();
    for(const col of [{id:'all',name:'All sources'},...repo.data.collections]){
      const count=col.id==='all'?repo.data.saved.length:repo.data.saved.filter(s=>s.collectionId===col.id).length;
      const active=state.collection===col.id;
      const button=action(col.name+' · '+count,null,'collection-chip'+(active?' active':''),()=>{
        state.collection=col.id;
        renderSaved();
        collections.querySelector('[aria-pressed=true]')?.focus({preventScroll:true});
      });
      button.setAttribute('aria-pressed',String(active));
      collections.append(button);
    }
    const filter=$('saved-filter').value.trim();
    const rows=repo.searchSaved(filter,state.collection==='all'?null:state.collection);
    renderPassages(rows,filter);
    $('saved-list').replaceChildren(...rows.map((s,i)=>sourceCard(s,i,true)));
    const guide=$('saved-guide');
    if(guide){
      guide.hidden=!repo.data.saved.length;
      guide.textContent=repo.data.passages.length
        ? 'Right-click selected text in Live Web to save another passage. Choose Compare on two passages to read them together.'
        : 'In Live Web, select text, right-click and choose Save passage. Appa keeps the source and date with the words.';
    }
    const summary=$('saved-summary');
    summary.hidden=!rows.length;
    summary.textContent=rows.length+' '+(filter?'matching':'saved')+' source'+(rows.length===1?'':'s');
    $('manage-collection').hidden=state.collection==='all'||state.collection===L.DEFAULT;
    $('new-collection').disabled=repo.data.collections.length>=L.LIMITS.collections;
    const empty=$('saved-empty');
    empty.hidden=!!rows.length;empty.replaceChildren();
    if(rows.length)return;
    if(!repo.data.saved.length&&!filter&&state.collection==='all'){
      const img=el('img');
      img.src=repo.data.preferences.artwork==='original'?'/icons/appa-original.png':'/icons/appa.svg';
      img.alt='';img.width=88;img.height=88;
      const how=el('p');
      how.append('In Live Web, select a sentence, right-click and choose ',el('strong','','Save passage'),
        '. Appa keeps the source and date. Save another passage to compare them side by side.');
      const buttons=el('div','button-row');
      buttons.append(action('Explore sources','arrow','primary-button',()=>{setView('search');$('query').focus();}),
        action('Import library',null,'small-button',()=>$('import-file').click()));
      empty.append(img,el('h2','','Keep the part you came for'),how,
        el('p','','For just the link, use the star in Live Web or Save on a Research result.'),buttons);
      return;
    }
    const reset=action(filter?'Clear search':'Show all sources',null,'small-button',()=>{
      if(!filter)state.collection='all';
      $('saved-filter').value='';renderSaved();$('saved-filter').focus();
    });
    const hint=filter
      ? (compared.length?'The passages selected for comparison stay above. Try a shorter search.':'Try a word from the address, title, passage or note.')
      : 'Open All sources and choose Move on a saved link. Its passages and notes move with it.';
    empty.append(el('h2','',filter?'No matches here':'This collection is empty'),el('p','',hint),reset);
    if(filter&&state.collection!=='all'){
      empty.append(action('Search all sources',null,'text-button',()=>{
        state.collection='all';renderSaved();$('saved-filter').focus();
      }));
    }
  }
  function createCollection(){editor('New collection',[inputField('Collection name')],'Create',()=>{const c=repo.createCollection($('editor-input').value);state.collection=c.id;refreshLibrary();toast('Collection created.',true);});}
  function manageCollection(){const col=repo.collection(state.collection);if(!col||col.id===L.DEFAULT)return;const del=action('Delete collection','trash','text-button danger-text',()=>{ $('editor-dialog').close();const check=el('label','setting-row'),input=el('input');input.id='delete-sources';input.type='checkbox';check.append(el('span','','Also remove its links, offline copies, passages and notes'),input);editor('Delete '+col.name+'?',[el('p','','By default, its sources move to Reading list. You can undo this change.'),check],'Delete collection',()=>{repo.deleteCollection(col.id,$('delete-sources').checked);state.collection=L.DEFAULT;refreshLibrary();toast('Collection deleted.',true);});});editor('Manage collection',[inputField('Collection name',col.name),del],'Rename',()=>{repo.renameCollection(col.id,$('editor-input').value);refreshLibrary();toast('Collection renamed.',true);});}
  function moveSource(source){editor('Move saved source',[el('p','help-text',source.title),selectField('Collection',repo.data.collections.map(c=>[c.id,c.name]),source.collectionId,'move-target')],'Move',()=>{const id=$('move-target').value;repo.move(source.url,id);refreshLibrary();toast('Moved to '+repo.collection(id).name+'.',true);});}
  function renderHistory(){$('history-off').hidden=repo.data.historyEnabled;$('history-description').textContent=repo.data.historyEnabled?'Up to 20 searches, kept in this browser.':'History is off. Queries are not retained here.';$('history-list').replaceChildren();$('clear-history').hidden=!repo.data.history.length;if(repo.data.historyEnabled&&!repo.data.history.length)$('history-list').append(el('p','help-text','Your next search will appear here.'));repo.data.history.forEach(h=>{const b=action('', 'history','history-item',()=>search(h.query,{mode:h.mode,connector:h.connector_id})),t=el('span','',h.query);t.append(el('small','',new Date(h.at).toLocaleString()+' · '+(h.mode==='web'?'Web':'Answer')));b.append(t,icon('arrow'));$('history-list').append(b);});}
  function downloadText(name,value,type){
    const url=URL.createObjectURL(new Blob([value],{type}));
    const a=el('a');a.href=url;a.download=name;document.body.append(a);
    try{a.click();}finally{a.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);}
  }
  function exportLibrary(){
    downloadText('appa-saved-links-'+new Date().toISOString().slice(0,10)+'.json',
      repo.blocked&&repo.rawBackup?repo.rawBackup:JSON.stringify(repo.exportData()),'application/json');
    toast(repo.blocked?'Original stored data backup requested. Keep it before repairing or erasing the library.':'Library export requested. The file includes saved passages, notes and offline documents.');
  }
  async function renderImport(){
    state.importJob?.abort();
    const controller=new AbortController();state.importJob=controller;state.importPreview=null;
    $('import-commit').disabled=true;$('import-error').hidden=true;$('import-preview').replaceChildren();
    $('import-summary').replaceChildren(notice('Checking the file in the background. You can cancel at any time.','Preparing import preview'));
    try{
      const p=await repo.previewImportFile(state.importFile,$('import-policy').value,{signal:controller.signal});
      if(state.importJob!==controller||!$('import-dialog').open)return;
      state.importPreview=p;
      $('import-summary').replaceChildren(notice(`${p.added} new · ${p.replaced} replacements · ${p.duplicates} duplicates · ${p.rejectedCount} rejected · ${p.collectionsAdded} new collections · ${p.packsAdded} offline copies · ${p.passagesAdded} passages`,'Import preview'));
      if(p.passagesAdded)$('import-summary').append(notice('Imported passages, dates and notes are unverified.','Imported passages'));
      if(p.packsAdded)$('import-summary').append(notice('Imported documents are unverified copies. Exported source receipts, hashes and retrieval dates are discarded. Fetch a source again to obtain a new receipt.','Imported copies'));
      if(p.overflow)$('import-summary').append(notice('This exceeds the current library storage limits. No changes can be committed.','Library limit',true));
      $('import-preview').replaceChildren(...p.preview.map(source=>{const n=el('div','import-item',source.title);n.append(el('small','',source.importStatus+' · '+source.domain));return n;}));
      if(p.rejectedCount){const details=el('details');details.append(el('summary','',`${p.rejectedCount} rejected records; showing up to ${L.LIMITS.diagnostics}`));p.rejected.forEach(reason=>details.append(el('p','help-text',reason)));$('import-preview').append(details);}
      $('import-commit').disabled=!p.valid;
    }catch(error){if(state.importJob!==controller||controller.signal.aborted)return;state.importPreview=null;$('import-commit').disabled=true;$('import-summary').replaceChildren();$('import-preview').replaceChildren();$('import-error').textContent=error.message;$('import-error').hidden=false;}
    finally{if(state.importJob===controller)state.importJob=null;}
  }
  function keepOffline(source,result){localChange(()=>repo.keepOffline(source,result),result.provenance==='imported_unverified'?'Unverified imported copy stored on this device.':'Extracted document and receipt stored offline on this device.',true);if(state.reader?.source.url===source.url)renderReader(state.reader.document,source,state.reader.context||{});}
  function removeOffline(source){const remembered=readerMemory.get(source.url);if(remembered)delete remembered.offlineStoredAt;if(state.reader?.source.url===source.url)delete state.reader.offlineStoredAt;localChange(()=>repo.removeOffline(source.url),'Offline copy removed. The saved link remains.',true);if(state.reader?.source.url===source.url)renderReader(state.reader.document,source,state.reader.context||{});}
  function cancelReaderJob(){const job=state.readerJob;state.readerJob=null;if(job){job.controller.abort();clearTimeout(job.timer);void cancelJob(job.id);}}
  function updateReaderLayout(){const visible=state.reader?.open&&state.view!=='settings';$('reader-pane').hidden=!visible;$('workspace').classList.toggle('reader-open',!!visible&&wide.matches);const modal=!!visible&&!wide.matches;$('reader-pane').setAttribute('role',modal?'dialog':'region');if(modal)$('reader-pane').setAttribute('aria-modal','true');else $('reader-pane').removeAttribute('aria-modal');$('primary-column').inert=modal;$('topbar').inert=modal;$('main-nav').inert=modal;document.body.style.overflow=modal?'hidden':'';document.querySelectorAll('[data-source-url]').forEach(n=>n.classList.toggle('selected-source',!!visible&&n.dataset.sourceUrl===state.reader.source.url));}
  function rememberReader(){if(!state.reader?.document)return;readerMemory.delete(state.reader.source.url);readerMemory.set(state.reader.source.url,{document:state.reader.document,scroll:$('reader-scroll').scrollTop,offlineStoredAt:state.reader.offlineStoredAt});while(readerMemory.size>3)readerMemory.delete(readerMemory.keys().next().value);}
  function closeReader(fromPop=false){if(!state.reader?.open)return;if(!fromPop&&history.state?.reader){history.back();return;}rememberReader();cancelReaderJob();state.readerSerial++;state.reader.open=false;updateReaderLayout();const invoker=state.reader.invoker;if(invoker?.isConnected)invoker.focus({preventScroll:true});else document.querySelector(`[data-source-url="${CSS.escape(state.reader.source.url)}"] .source-action`)?.focus({preventScroll:true});}
  async function openReader(source,invoker=document.activeElement,context={}){if(state.reader?.source.url===source.url&&state.reader.document&&!context.forceRefresh&&!context.offlineOnly){state.reader.open=true;state.reader.invoker=invoker;state.reader.context=context;if(context.evidence){renderReader(state.reader.document,source,context);$('reader-scroll').scrollTop=0;}updateReaderLayout();if(!history.state?.reader)history.pushState({appaView:state.view,reader:true},'','#reader');$('reader-title').focus({preventScroll:true});return;}rememberReader();cancelReaderJob();const serial=++state.readerSerial;state.reader={source,invoker,context,open:true,document:null};updateReaderLayout();if(!history.state?.reader)history.pushState({appaView:state.view,reader:true},'','#reader');$('reader-title').textContent=source.title;$('reader-content').replaceChildren();const loading=el('p','reader-loading');loading.append(el('span','spinner'),el('span','','Opening the source through Appa…'));$('reader-content').append(loading);$('reader-scroll').scrollTop=0;$('reader-title').focus({preventScroll:true});const remembered=readerMemory.get(source.url);if(remembered&&!context.forceRefresh&&!context.offlineOnly){state.reader.document=remembered.document;state.reader.offlineStoredAt=remembered.offlineStoredAt;renderReader(remembered.document,source,context);$('reader-scroll').scrollTop=context.evidence?0:remembered.scroll;return;}const offline=repo.pack(source.url);if(offline&&!context.forceRefresh){state.reader.document=offline.result;state.reader.offlineStoredAt=offline.storedAt;renderReader(offline.result,source,context);return;}if(context.offlineOnly&&!context.forceRefresh){$('reader-content').replaceChildren(notice('The kept copy is no longer available on this device.','No offline text'));return;}const job={id:uuid(),controller:new AbortController(),timer:null,timedOut:false};job.timer=setTimeout(()=>{job.timedOut=true;job.controller.abort();void cancelJob(job.id);},60000);state.readerJob=job;let request={request_id:job.id};if(source.snapshot_id)request={...request,snapshot_id:source.snapshot_id,source_id:source.id};else if(source.url.startsWith('appa-file:'))request={...request,connector_id:source.connector_id,resource_id:source.resource_id};else request={...request,url:source.url};try{let r;try{r=await api('/api/read',request,job.controller.signal);}catch(error){if(source.snapshot_id&&['snapshot_not_found','snapshot_expired'].includes(error.code)){request=source.url.startsWith('appa-file:')?{request_id:job.id,connector_id:source.connector_id,resource_id:source.resource_id}:{request_id:job.id,url:source.url};r=await api('/api/read',request,job.controller.signal);}else throw error;}if(serial!==state.readerSerial)return;state.reader.document=r;renderReader(r,source,context);}catch(error){if(serial!==state.readerSerial||!state.reader.open)return;const n=notice(job.timedOut?'The source did not respond within the reader’s time limit.':error.message,'The reader could not open this source',true);n.append(action('Retry reading',null,'small-button',()=>{state.reader.document=null;openReader(source,invoker,context);}));if(externalURL(source.url))n.append(link(source.url,'Open original source','small-button'));n.append(action('Connections',null,'text-button',()=>settings('connections')));$('reader-content').replaceChildren(n);}finally{clearTimeout(job.timer);if(state.readerJob===job)state.readerJob=null;}}
  function renderReader(result,source,context){const root=$('reader-content'),doc=result.document||{},imported=result.provenance==='imported_unverified';root.replaceChildren();$('reader-title').textContent=cut(doc.title,1000)||source.title;const meta=el('div','reader-meta'),sourceURL=L.safeURL(source.url),sourceLabel=sourceURL?.startsWith('appa-file:')?(source.display_url||source.domain||sourceURL):(sourceURL||'Unverified source address');meta.append(el('p','',sourceLabel));if(!imported&&result.retrieved){const d=new Date(result.retrieved);if(Number.isFinite(d.getTime()))meta.append(el('p','','Retrieved '+d.toLocaleString()));}const actions=el('div','button-row');if(externalURL(source.url))actions.append(link(source.url,imported?'Open saved source ↗':'Open original ↗','small-button'));const save=action('Save','bookmark','small-button',()=>toggleSaved(source));save.dataset.saveUrl=source.url;updateSaveButton(save,source.url);actions.append(save,action('Text size',null,'small-button',readingControls),action('Fetch current source',null,'small-button',()=>openReader(source,state.reader.invoker,{...context,forceRefresh:true})));if(repo.pack(source.url))actions.append(action('Remove offline copy',null,'small-button',()=>removeOffline(source)));else actions.append(action('Keep offline','download','small-button',()=>keepOffline(source,result)));meta.append(actions);root.append(meta);if(imported)root.append(notice('This document came from an imported file. Appa has not verified that its text came from the saved URL. Exported receipts, hashes and retrieval dates were discarded. Fetch the current source to obtain a new extraction.','Imported copy — unverified'));if(state.reader?.offlineStoredAt){const n=notice((imported?'Added to this device ':'Stored ')+new Date(state.reader.offlineStoredAt).toLocaleString()+(imported?'. This is the local import time, not the source retrieval time.':'. This is the retained extraction; the original may have changed.'),'Reading an offline copy');root.append(n);}if(doc.truncated||result.extraction_warning)root.append(notice(cut(result.extraction_warning,1600)||'This is a partial extraction. Open the original for complete context.','Partial source text'));if(!imported&&context.evidence?.passages?.length){const d=el('details','evidence-detail');d.open=true;d.append(el('summary','','Passages supplied to this answer'));const ids=Array.isArray(context.passageIDs)?new Set(context.passageIDs.map(String)):null;context.evidence.passages.filter(p=>!ids?.size||ids.has(String(p.id))).slice(0,12).forEach(p=>d.append(el('blockquote','',cut(p.text,7000))));root.append(d);}const body=el('article','reader-body');const blocks=Array.isArray(doc.blocks)?doc.blocks.slice(0,2000):[];let list=null;blocks.forEach(b=>{if(typeof b.text!=='string'||!b.text.trim())return;const kind=String(b.kind||b.type||'');let tag='p';if(kind==='code'||kind==='pre')tag='pre';else if(kind==='quote'||kind==='blockquote')tag='blockquote';else if(kind.includes('heading')||/^h[1-6]$/.test(kind))tag='h'+Math.min(6,Math.max(3,(Number(b.level)||Number(kind.slice(1))||1)+2));if(kind==='list_item'||kind==='li'){if(!list){list=el('ul');body.append(list);}list.append(el('li','',b.text));}else{list=null;body.append(el(tag,'',b.text));}});if(!body.children.length)body.append(el('p','','No readable text was extracted. The original source may provide more context.'));root.append(body);if(!imported&&(result.receipt||result.content_sha256)){const details=el('details','receipt-detail');details.append(el('summary','','Source receipt'),el('p','','This records fetched content and extraction. It does not establish whether the source’s claims are true.'));const grid=el('dl','receipt-grid');[['Source',source.url],['Retrieved',result.retrieved],['Content SHA-256',result.content_sha256],['Receipt SHA-256',result.receipt_sha256]].forEach(([name,v])=>{if(v)grid.append(el('dt','',name),el('dd','',v));});details.append(grid);if(result.content_sha256)details.append(action('Copy content digest',null,'small-button',()=>copyText(result.content_sha256)));const raw=el('details');raw.append(el('summary','','Complete receipt JSON'),el('pre','',JSON.stringify({url:result.url,retrieved:result.retrieved,content_sha256:result.content_sha256,receipt_sha256:result.receipt_sha256,receipt:result.receipt},null,2)));details.append(raw);root.append(details);}}
  function readingControls(){const field=selectField('Reader text size',[16,18,20,22,24].map(n=>[String(n),n+' px']),String(repo.data.preferences.readerSize),'reader-size-dialog');editor('Reading preferences',[field],'Apply',()=>{repo.setPreferences({readerSize:Number($('reader-size-dialog').value)});applyPreferences();});}
  async function copyText(value){try{await navigator.clipboard.writeText(value);toast('Copied.');}catch{toast('Copy is unavailable here. Select the displayed text and copy it manually.');}}
  function startFresh(){clearSearchResults();$('query').value='';setView('search',{focus:false});$('query').focus();}
  function commands(){const items=[['Focus search',()=>{setView('search',{focus:false});$('query').focus();}],['Start a fresh search',startFresh],['Open Saved library',()=>setView('saved')],['Open Recent searches',()=>setView('history')],['Appearance settings',()=>settings('appearance')],['Reading preferences',()=>settings('reading')],['Connection settings',()=>settings('connections')],['Data and export',()=>settings('data')],['Export saved links',exportLibrary],['Import saved links',()=>{settings('data');$('import-file').click();}],['Open another workspace',()=>window.open('/','_blank','noopener')]];if(state.active)items.unshift(['Stop current '+(state.active.phase==='answer'?'answer':'search'),()=>stopSearch()]);if(state.reader?.open)items.push(['Close source reader',()=>closeReader()]);const q=$('command-filter').value.trim().toLowerCase();$('command-list').replaceChildren(...items.filter(([label])=>(!nativeClient||label!=='Open another workspace')&&label.toLowerCase().includes(q)).map(([label,fn])=>action(label,null,'',()=>{$('commands-dialog').close();fn();})));}
  function openCommands(){$('command-filter').value='';commands();openDialog('commands-dialog');$('command-filter').focus();}
  function syncOnline(){$('offline-banner').hidden=navigator.onLine;if(!navigator.onLine){$('connection-label').textContent='Offline';$('connection-button').classList.add('disconnected');}}
  const run=fn=>async event=>{try{await fn(event);}catch(error){toast(error.message||'This action could not finish.');}};

  if(nativeClient){$('install-app').closest('.settings-group').hidden=true;$('new-workspace').hidden=true;document.querySelector('#settings-shortcuts .help-text').textContent='Use / to focus search and Escape to close the active reader or dialog. Window controls follow your system.';}
  $('search-form').addEventListener('submit',event=>{event.preventDefault();if(!state.composing)void search($('query').value);});$('query').addEventListener('compositionstart',()=>state.composing=true);$('query').addEventListener('compositionend',()=>state.composing=false);
  $('search-stop').addEventListener('click',()=>stopSearch());$('new-search').addEventListener('click',startFresh);$('brand-home').addEventListener('click',()=>setView('search',{focus:false}));$('answer-selected').addEventListener('click',()=>void answerFromSelected());
  document.querySelectorAll('[data-view]').forEach(n=>n.addEventListener('click',()=>setView(n.dataset.view)));document.querySelectorAll('[data-query]').forEach(n=>n.addEventListener('click',()=>void search(n.dataset.query)));document.querySelectorAll('[data-settings]').forEach(n=>n.addEventListener('click',()=>renderSettings(n.dataset.settings)));
  $('connector-select').addEventListener('change',()=>{
    if($('connector-select').value==='offline-library'){searchSubmission++;prepareOfflineSearch();}
    updateSearchOptions();
  });
  document.querySelectorAll('[name=search-mode]').forEach(n=>n.addEventListener('change',updateSearchOptions));
  $('connection-button').addEventListener('click',()=>settings('connections'));$('about-shortcut').addEventListener('click',()=>{settings('appearance');requestAnimationFrame(()=>$('about-appa').scrollIntoView());});
  $('refresh-status').addEventListener('click',run(async()=>{await refreshStatus();await getSession();await loadConnections();}));
  $('access-form').addEventListener('submit',async event=>{event.preventDefault();$('session-error').hidden=true;const submit=event.submitter;submit.disabled=true;try{const token=$('server-token').value.trim();if(/[\r\n]/.test(token))throw Error('Enter the token on one line.');await exchangeSession(token,$('session-scope').value,$('device-name').value.trim()||'Appa browser');await refreshStatus();toast('Device connected. The entered token was cleared.');}catch(error){$('session-error').hidden=false;$('session-error').textContent=error.message;}finally{submit.disabled=false;}});
  $('signout').addEventListener('click',run(async()=>{
    const revocation=bounded('/api/session/logout',{},5000);
    forgetSession();
    try{await revocation;toast('This session is disconnected. Saved links remain on this device.');}
    catch(error){if(!sessionDenied(error))toast('Signed out on this device. Appa could not confirm server revocation.');}
  }));
  document.querySelectorAll('[name=theme]').forEach(n=>n.addEventListener('change',()=>updatePreference({theme:n.value})));$('welcome-setting').addEventListener('change',e=>updatePreference({welcome:e.target.value}));$('artwork-setting').addEventListener('change',e=>updatePreference({artwork:e.target.value}));$('contrast-setting').addEventListener('change',e=>updatePreference({contrast:e.target.checked}));$('motion-setting').addEventListener('change',e=>updatePreference({motion:e.target.checked?'reduce':'system'}));$('density-setting').addEventListener('change',e=>updatePreference({density:e.target.value}));$('reader-size').addEventListener('change',e=>updatePreference({readerSize:Number(e.target.value)}));$('reset-appearance').addEventListener('click',()=>updatePreference({theme:'gunmetal',contrast:false,motion:'system',density:'comfortable',welcome:'auto',artwork:'refined'}));matchMedia('(prefers-color-scheme: light)').addEventListener('change',()=>AppaTheme.apply(repo.data.preferences));
  $('saved-filter').addEventListener('input',renderSaved);$('new-collection').addEventListener('click',createCollection);$('manage-collection').addEventListener('click',manageCollection);$('saved-export').addEventListener('click',exportLibrary);$('export-saved').addEventListener('click',exportLibrary);
  $('enable-history').addEventListener('click',()=>localChange(()=>repo.setHistory(true),'Recent searches will be kept here.'));$('history-toggle').addEventListener('change',e=>{if(!localChange(()=>repo.setHistory(e.target.checked),e.target.checked?'History enabled.':'Recent searches cleared and history turned off.'))e.target.checked=repo.data.historyEnabled;});$('clear-history').addEventListener('click',()=>localChange(()=>repo.clearHistory(),'Recent searches cleared.'));
  const undo=()=>localChange(()=>repo.undo(),'Library change undone.');$('undo-library').addEventListener('click',undo);$('toast-undo').addEventListener('click',undo);
  $('import-saved').addEventListener('click',()=>$('import-file').click());$('import-file').addEventListener('change',run(async e=>{const file=e.target.files?.[0];if(!file)return;if(file.size>L.LIMITS.importBytes)throw Error('Choose an Appa JSON export no larger than 8 MiB.');state.importFile=file;$('import-filename').textContent=file.name;$('import-policy').value='keep';openDialog('import-dialog');void renderImport();e.target.value='';}));$('import-policy').addEventListener('change',renderImport);$('import-commit').addEventListener('click',()=>{try{repo.commitImport(state.importPreview);if(state.reader?.open)closeReader(true);state.reader=null;readerMemory.clear();refreshLibrary();$('import-dialog').close();toast('Reviewed saved links imported.',true);}catch(error){$('import-error').hidden=false;$('import-error').textContent=error.message;}});
  $('clear-local').addEventListener('click',()=>confirmAction('Erase this device’s data?','Saved links, passages, notes, offline documents, collections, recent searches, and preferences will be removed from this Appa installation. Export first if you want a copy. Server records and your session are separate.','Erase local data',()=>{repo.erase();storage.removeItem(sourceKey);choices={...sourceDefaults};fillChoices();$('source-rules').open=false;clearTransient();state.collection='all';applyPreferences();refreshLibrary();toast('Local links, passages, notes, offline documents, history, and preferences erased.');}));
  $('editor-form').addEventListener('submit',async e=>{e.preventDefault();const submit=$('editor-submit');submit.disabled=true;$('editor-error').hidden=true;try{await state.editor?.();$('editor-dialog').close();}catch(error){$('editor-error').textContent=error.message;$('editor-error').hidden=false;}finally{submit.disabled=false;}});
  document.querySelectorAll('[data-close]').forEach(n=>n.addEventListener('click',()=>$(n.dataset.close).close()));document.querySelectorAll('dialog').forEach(d=>{d.addEventListener('close',()=>{if(d.id==='editor-dialog'&&!d.open){state.editor=null;$('editor-body').replaceChildren();}if(d.id==='import-dialog'){state.importJob?.abort();state.importJob=null;state.importFile=null;state.importPreview=null;$('import-preview').replaceChildren();$('import-summary').replaceChildren();}if(d.contains($('toast')))document.body.append($('toast'));if(!d.open){if(d._returnFocus?.isConnected)d._returnFocus.focus({preventScroll:true});else $(state.view+'-title')?.focus({preventScroll:true});}});d.addEventListener('click',e=>{if(e.target!==d)return;const r=d.getBoundingClientRect();if(e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom)d.close();});});
  $('reader-close').addEventListener('click',()=>closeReader());$('reader-reading').addEventListener('click',readingControls);wide.addEventListener('change',updateReaderLayout);
  $('commands-open').addEventListener('click',openCommands);$('commands-settings').addEventListener('click',openCommands);$('command-filter').addEventListener('input',commands);$('new-workspace').addEventListener('click',()=>window.open('/','_blank','noopener'));
  document.addEventListener('keydown',event=>{const editing=['INPUT','TEXTAREA','SELECT'].includes(document.activeElement?.tagName)||document.activeElement?.isContentEditable;const dialog=document.querySelector('dialog[open]');if(event.key==='/'&&!editing&&!event.isComposing&&!dialog){event.preventDefault();if(state.reader?.open&&!wide.matches)closeReader(true);setView('search',{focus:false});$('query').focus();}if(event.key==='Escape'&&!dialog&&state.reader?.open){event.preventDefault();closeReader();}if(event.key==='Tab'&&!dialog&&state.reader?.open&&!wide.matches&&state.view!=='settings'){const nodes=[...$('reader-pane').querySelectorAll('button,a[href],input,select,summary,[tabindex="0"]')].filter(n=>!n.disabled&&n.getClientRects().length);if(!nodes.length)return;const first=nodes[0],last=nodes.at(-1);if(event.shiftKey&&(document.activeElement===first||!$('reader-pane').contains(document.activeElement))){event.preventDefault();last.focus();}else if(!event.shiftKey&&document.activeElement===last){event.preventDefault();first.focus();}}});
  window.addEventListener('popstate',e=>{const view=e.state?.appaView||hashRoute()||'search';if(state.reader){if(e.state?.reader)state.reader.open=true;else closeReader(true);}setView(view,{push:false,focus:false});updateReaderLayout();});
  window.addEventListener('hashchange',()=>{const view=hashRoute();if(view&&view!==state.view){closeReader(true);setView(view,{push:false,focus:false});}});
  window.addEventListener('storage',event=>{
    if(event.key===sourceKey||event.key===null)applyChoices(readChoices(),{remember:false});
    if((event.key===proofKey||event.key===null)&&storedProof()!==state.csrf){
      changeSession(storedProof());
      sessionReady=(async()=>{try{await getSession();await loadConnections();}catch{}})();
    }
    if(event.key===null||[L.KEY,L.LEGACY_KEY].includes(event.key)){compared=[];repo.reload();applyPreferences();refreshLibrary();}});window.addEventListener('offline',syncOnline);window.addEventListener('online',()=>{syncOnline();sessionReady=(async()=>{await refreshStatus();try{await getSession();await loadConnections();}catch{}})();});
  window.addEventListener('pagehide',event=>{const ids=[state.active?.id,state.readerJob?.id].filter(Boolean);ids.forEach(id=>{void api('/api/cancel',{request_id:id},undefined,{keepalive:true}).catch(()=>{});});if(event.persisted)changeSession(state.csrf);});
  window.addEventListener('pageshow',event=>{if(event.persisted)sessionReady=(async()=>{await recheckSession();await loadConnections();})();});
  document.addEventListener('visibilitychange',()=>{if(!document.hidden&&state.csrf)void recheckSession();});
  setInterval(()=>{if(!document.hidden&&state.session)void recheckSession();},30000);
  window.addEventListener('beforeinstallprompt',e=>{e.preventDefault();state.installPrompt=e;});window.addEventListener('appinstalled',()=>{state.installPrompt=null;toast('Appa installed.');});$('install-app').addEventListener('click',run(async()=>{if(state.installPrompt){const p=state.installPrompt;state.installPrompt=null;await p.prompt();await p.userChoice;return;}$('install-help').hidden=false;$('install-help').textContent=matchMedia('(display-mode: standalone)').matches||navigator.standalone?'Appa is already open as an installed app.':!isSecureContext?'Open Appa through HTTPS on your phone to use the installable shell.':/iPhone|iPad|iPod/.test(navigator.userAgent)?'In Safari, open Share and choose Add to Home Screen. Availability follows your browser and device.':'Open your browser’s menu and look for Install app or Add to home screen.';}));
  updateSearchOptions();
  const initialView=hashRoute()||'search';const initialHash=hashRoute()?location.hash:'';history.replaceState({appaView:initialView,reader:false},'',location.pathname+location.search+initialHash);applyPreferences();refreshLibrary();renderHistory();setView(initialView,{push:false,focus:false});syncOnline();let sessionReady=initializeSession();
  if(!nativeClient&&'serviceWorker'in navigator&&isSecureContext)navigator.serviceWorker.register('/sw.js').catch(()=>{/* The live application remains usable without its offline shell. */});
  // Native hosts may verify interface initialization separately from service availability.
  document.documentElement.dataset.appaReady='true';
})();
