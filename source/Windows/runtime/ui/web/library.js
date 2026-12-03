/* Appa's local library stores explicitly saved sources, passages and offline copies. */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.AppaLibrary = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';
  const KEY = 'appa.library.v2', LEGACY_KEY = 'appa.mobile.v1';
  const LIMITS = Object.freeze({ passages: 240, passageLength: 8000, noteLength: 4000, saved: 100, collections: 12, importBytes: 8388608, history: 20, packs: 12, packBytes: 327680, totalPackBytes: 3145728, importSaved: 1000, importCollections: 120, diagnostics: 50, jsonDepth: 24, jsonNodes: 100000, jsonMembers: 64, jsonArrayItems: 2000, jsonString: 65536, jsonStringTotal: 4194304, jsonKey: 256, importTimeoutMs: 10000 });
  const importPlans = new WeakMap();
  // Never promote a URL supplied by a file or website to a trusted script URL.
  const importWorkerPath = '/import-worker.js';
  const importWorkerURL = typeof window === 'object' && window.trustedTypes
    ? window.trustedTypes.createPolicy('appa-library-import', {
        createScriptURL: () => importWorkerPath
      }).createScriptURL(importWorkerPath)
    : importWorkerPath;
  const JSON_ESCAPES=Object.freeze({'"':34,'\\':92,'/':47,b:8,f:12,n:10,r:13,t:9});
  const DEFAULT = 'reading-list';
  const text = (value, max) => { if (typeof value !== 'string') return ''; let end=0,count=0; for (const char of value) { if(count++===max)break; end+=char.length; } return value.slice(0,end); };
  const clone = value => JSON.parse(JSON.stringify(value));
  const uid = () => globalThis.crypto?.randomUUID?.() || 'local-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2);
  const nameKey = value => value.trim().toLocaleLowerCase();
  // Reject amplification before allocating the JSON object graph. Only object
  // keys are decoded here; values are counted in place. Stack/key-set storage
  // is bounded by depth * members * key length, independent of input width.
  function scanJSON(raw, mode='import') {
    const malformed=()=>{ throw new Error('This file is not valid JSON. Nothing was imported.'); };
    const budget=name=>{ throw new Error('The JSON exceeds the supported '+name+' limit. Nothing was imported.'); };
    if(typeof raw!=='string'||raw.length>LIMITS.importBytes) throw new Error('Choose a JSON export no larger than 8 MiB.');
    let bytes=0;
    for(let i=0;i<raw.length;i++) {
      const c=raw.charCodeAt(i);
      if(c<0x80)bytes++;else if(c<0x800)bytes+=2;
      else if(c>=0xd800&&c<=0xdbff&&raw.charCodeAt(i+1)>=0xdc00&&raw.charCodeAt(i+1)<=0xdfff){bytes+=4;i++;}else bytes+=3;
      if(bytes>LIMITS.importBytes)throw new Error('Choose a JSON export no larger than 8 MiB.');
    }
    let at=0,nodes=0,stringTotal=0;
    const rootKeys=new Set(mode==='storage'?['version','revision','collections','saved','packs','passages','historyEnabled','history','preferences']:['format','schema_version','exported_at','collections','saved','packs','passages']);
    const skip=()=>{while(at<raw.length&&(raw[at]===' '||raw[at]==='\t'||raw[at]==='\r'||raw[at]==='\n'))at++;};
    function string(key=false) {
      if(raw[at++]!=='"')malformed();
      let length=0,decoded='';
      while(at<raw.length) {
        let code=raw.charCodeAt(at++);
        if(code===34)return decoded;
        if(code<32)malformed();
        if(code===92) {
          if(at>=raw.length)malformed();
          const escape=raw[at++];
          if(escape==='u') {
            code=0;
            for(let n=0;n<4;n++) {const h=raw.charCodeAt(at++);const digit=h>=48&&h<=57?h-48:h>=65&&h<=70?h-55:h>=97&&h<=102?h-87:-1;if(digit<0)malformed();code=code*16+digit;}
          } else {if(!Object.hasOwn(JSON_ESCAPES,escape))malformed();code=JSON_ESCAPES[escape];}
        }
        if(++length>(key?LIMITS.jsonKey:LIMITS.jsonString))budget(key?'object-key length':'decoded-string length');
        if(++stringTotal>LIMITS.jsonStringTotal)budget('aggregate decoded-string');
        if(key)decoded+=String.fromCharCode(code);
      }
      malformed();
    }
    function value(depth,rootField) {
      if(depth>LIMITS.jsonDepth)budget('nesting depth');
      if(++nodes>LIMITS.jsonNodes)budget('aggregate node');
      skip();const char=raw[at];
      if(rootField&&['saved','collections','packs','passages','history'].includes(rootField)&&char!=='[')throw new Error('The Appa '+rootField+' field must be an array. Nothing was imported.');
      if(rootField&&['format','exported_at'].includes(rootField)&&char!=='"')throw new Error('The Appa '+rootField+' field must be text. Nothing was imported.');
      if(char==='{') {
        at++;skip();const keys=new Set();let members=0;
        if(raw[at]==='}'){at++;return;}
        for(;;) {
          if(++members>(depth===0?16:LIMITS.jsonMembers))budget('object member');
          skip();const key=string(true);
          if(keys.has(key))throw new Error('Duplicate JSON object keys are not supported. Nothing was imported.');
          keys.add(key);
          if(depth===0&&!rootKeys.has(key))throw new Error('The Appa export contains an unsupported root field. Nothing was imported.');
          skip();if(raw[at++]!==':')malformed();value(depth+1,depth===0?key:undefined);skip();
          const next=raw[at++];if(next==='}')return;if(next!==',')malformed();
        }
      }
      if(char==='[') {
        let maximum=LIMITS.jsonArrayItems;
        if(rootField==='saved')maximum=mode==='storage'?LIMITS.saved:LIMITS.importSaved;
        if(rootField==='collections')maximum=mode==='storage'?LIMITS.collections:LIMITS.importCollections;
        if(rootField==='packs')maximum=LIMITS.packs;
        if(rootField==='passages')maximum=LIMITS.passages;
        if(rootField==='history')maximum=LIMITS.history;
        at++;skip();let items=0;if(raw[at]===']'){at++;return;}
        for(;;) {
          if(++items>maximum) {if(rootField==='packs')throw new Error('An import may contain at most 12 offline packs. Nothing was imported.');budget(rootField?rootField+' record':'array item');}
          value(depth+1);skip();const next=raw[at++];if(next===']')return;if(next!==',')malformed();
        }
      }
      if(char==='"'){string();return;}
      for(const literal of ['true','false','null'])if(raw.startsWith(literal,at)){at+=literal.length;return;}
      const start=at;if(raw[at]==='-')at++;
      if(raw[at]==='0')at++;else{if(!(raw[at]>='1'&&raw[at]<='9'))malformed();while(raw[at]>='0'&&raw[at]<='9'){if(at-start>128)budget('number length');at++;}}
      if(raw[at]==='.') {at++;if(!(raw[at]>='0'&&raw[at]<='9'))malformed();while(raw[at]>='0'&&raw[at]<='9'){if(at-start>128)budget('number length');at++;}}
      if(raw[at]==='e'||raw[at]==='E') {at++;if(raw[at]==='+'||raw[at]==='-')at++;if(!(raw[at]>='0'&&raw[at]<='9'))malformed();while(raw[at]>='0'&&raw[at]<='9'){if(at-start>128)budget('number length');at++;}}
      if(at-start>128)budget('number length');
    }
    skip();if(raw[at]!=='{')throw new Error('Choose an Appa JSON object export. Nothing was imported.');
    value(0);skip();if(at!==raw.length)malformed();return {bytes,nodes,stringTotal};
  }
  function parseJSON(raw,mode='import') {scanJSON(raw,mode);try{return JSON.parse(raw);}catch{throw new Error('This file is not valid JSON. Nothing was imported.');}}
  function rememberImport(repository,preview) {
    importPlans.set(preview,{owner:repository,snapshot:repository.data,revision:preview.revision,valid:preview.valid,overflow:preview.overflow,next:preview.valid?clone(preview.next):null});
    return preview;
  }
  function blank() { return { version: 2, revision: 0, collections: [{ id: DEFAULT, name: 'Reading list' }], saved: [], packs: [], passages: [], historyEnabled: false, history: [], preferences: { theme: 'gunmetal', readerSize: 18, contrast: false, motion: 'system', welcome: 'auto', visited: false, density: 'comfortable', artwork: 'refined' } }; }
  function safeURL(value) {
    if(typeof value!=='string'||value.length>3000)return null;
    try { const u = new URL(value); if (u.username || u.password) return null;
      if (u.protocol === 'https:') return u.href;
      if (u.protocol === 'appa-file:' && /^[a-z0-9_-]+$/i.test(u.hostname) && !u.search && !u.hash) return u.href;
    } catch {} return null;
  }
  function prefs(value = {}) {
    return { theme: ['gunmetal','paper','system'].includes(value.theme) ? value.theme : 'gunmetal', readerSize: Number.isFinite(+value.readerSize) ? Math.max(16, Math.min(24, +value.readerSize)) : 18, contrast: value.contrast === true, motion: value.motion === 'reduce' ? 'reduce' : 'system', welcome: ['auto','always','compact'].includes(value.welcome) ? value.welcome : 'auto', visited: value.visited === true, density: value.density === 'compact' ? 'compact' : 'comfortable', artwork: value.artwork === 'original' ? 'original' : 'refined' };
  }
  function portableIdentity(item,fallbackURL) {
    if(!item||typeof item!=='object'||Array.isArray(item))throw new Error('The portable source is not an object.');
    const url=safeURL(item.url===undefined?fallbackURL:item.url);
    if(!url||new URL(url).protocol!=='https:'||![undefined,null,'','public'].includes(item.connector_id)||![undefined,null,''].includes(item.resource_id)||![undefined,null,'','public'].includes(item.data_class))throw new Error('Portable imports accept public HTTPS links only; select private sources from this device’s connections.');
    return url;
  }
  function record(item, collectionId = DEFAULT, {imported=false} = {}) {
    if (!item || typeof item !== 'object') throw new Error('The source record is not an object.');
    if(imported)portableIdentity(item);
    const url = safeURL(item.url); if (!url) throw new Error('The source has an unsupported or unsafe URL.');
    const u = new URL(url), internal = u.protocol === 'appa-file:';
    const connector = text(item.connector_id, 120), resource = text(item.resource_id, 2048);
    if (internal && (!/^files:[a-z0-9_-]+$/i.test(connector) || !resource || resource.startsWith('/') || resource.includes('\\') || resource.split('/').some(p => !p || p === '.' || p === '..') || /[\x00-\x1f]/.test(resource))) throw new Error('The private source lacks a valid connector and relative resource.');
    if (internal) { let decoded; try { decoded=decodeURIComponent(u.pathname.slice(1)); } catch { throw new Error('The private source path is malformed.'); } if(u.hostname.toLowerCase()!==connector.slice(6).toLowerCase()||decoded!==resource) throw new Error('The private source identity does not match its connector and resource.'); }
    const unverified=imported||item.provenance==='imported_unverified';
    return { id: text(item.id, 100) || uid(), title: text(item.title, 500).trim() || u.hostname, url, snippet: text(item.snippet, 2000), domain: internal ? text(item.display_url, 500) || u.hostname + u.pathname : u.hostname.replace(/^www\./,''), engines: !unverified&&Array.isArray(item.engines) ? item.engines.filter(v => typeof v === 'string').slice(0,5).map(v => text(v,40)) : [], provenance:unverified?'imported_unverified':'local_saved', collectionId, savedAt: Number.isFinite(item.savedAt) && item.savedAt >= 0 ? item.savedAt : Date.now(), connector_id: connector || 'public', resource_id: resource, data_class: internal || item.data_class === 'private' ? 'private' : 'public', display_url: internal ? text(item.display_url, 500) : url };
  }
  function packRecord(value,{imported=false,trustedCapture=false}={}) {
    const url=safeURL(value?.url);
    if (!url || !value.result || !value.result.document || !Array.isArray(value.result.document.blocks)) throw new Error('The offline pack has no valid source document.');
    const r=value.result, blocks=r.document.blocks;
    if(imported){portableIdentity(value);portableIdentity(r,url);}
    if(imported&&r.url!==undefined&&safeURL(r.url)!==url)throw new Error('The offline document URL does not match its saved source.');
    if(blocks.length>2000||blocks.some(b=>!b||typeof b.text!=='string'||b.text.length>20000)) throw new Error('The offline pack contains unsupported document blocks.');
    const unverified=imported||!trustedCapture||r.provenance==='imported_unverified'||value.provenance==='imported_unverified';
    const provenance=unverified?'imported_unverified':'local_capture';
    const result={url,provenance,document:{title:text(r.document.title,1000),truncated:r.document.truncated===true,blocks:blocks.map(b=>({text:b.text,kind:text(b.kind||b.type||'text',40),level:Number.isInteger(b.level)?b.level:undefined}))}};
    // Exported receipts, digests and dates cannot authenticate imported bytes.
    // Never preserve these claims, even if an export asserts local_capture.
    if(!unverified)Object.assign(result,{retrieved:text(r.retrieved,100),content_sha256:text(r.content_sha256,128),receipt_sha256:text(r.receipt_sha256,128),evidence_scope:text(r.evidence_scope,100),extraction_warning:text(r.extraction_warning,2000),receipt:r.receipt&&typeof r.receipt==='object'?clone(r.receipt):null});
    const pack={url,provenance,storedAt:!imported&&Number.isFinite(value.storedAt)&&value.storedAt>=0?value.storedAt:Date.now(),result};
    pack.bytes=new TextEncoder().encode(JSON.stringify(pack)).length;
    if(pack.bytes>LIMITS.packBytes) throw new Error('This offline document exceeds the 320 KiB per-source limit. Its saved link is unchanged.');
    return pack;
  }
  function passageRecord(raw, imported = false) {
    const url = safeURL(raw?.url);
    if (!url?.startsWith('https://') || url.length > 3000) throw new Error('A passage needs a supported HTTPS address.');
    if (typeof raw.text !== 'string' || !raw.text.trim() || text(raw.text, LIMITS.passageLength) !== raw.text) {
      throw new Error('Select between 1 and 8,000 characters to save a passage.');
    }
    const note = raw.note ?? '';
    if (typeof note !== 'string' || text(note, LIMITS.noteLength) !== note) throw new Error('Use up to 4,000 characters in a note.');
    if (!Number.isSafeInteger(raw.at) || raw.at < 0 || raw.at > 8640000000000000) throw new Error('The passage date is invalid.');
    const id = imported ? uid() : raw.id;
    if (typeof id !== 'string' || !/^[a-zA-Z0-9-]{1,100}$/.test(id)) throw new Error('The passage identifier is invalid.');
    return {id, url, text:raw.text, note, at:raw.at, imported:imported || raw.imported === true,
      importedNote:imported || raw.importedNote === true};
  }
  function libraryItems(data) {
    return {saved:data.saved, collections:data.collections, packs:data.packs, passages:data.passages};
  }
  function normalize(data) {
    if (!data || ![1,2,3].includes(data.version)) throw new Error('The local library version is unsupported. Export the existing data before replacing it.');
    const result = blank(), collectionMap = new Map();
    for (const raw of Array.isArray(data.collections) ? data.collections : []) {
      const name = text(typeof raw === 'string' ? raw : raw?.name, 64).trim();
      if (!name) continue;
      let col = result.collections.find(c => nameKey(c.name) === nameKey(name));
      if (!col && result.collections.length < LIMITS.collections) { col = { id: data.version >= 2 && typeof raw.id === 'string' && raw.id !== DEFAULT ? text(raw.id,100) : uid(), name }; if (result.collections.some(c => c.id === col.id)) col.id = uid(); result.collections.push(col); }
      if (col) { collectionMap.set(typeof raw === 'string' ? raw : raw.id, col.id); collectionMap.set(name, col.id); }
    }
    const seen = new Set(); let skipped = 0;
    for (const item of Array.isArray(data.saved) ? data.saved : []) {
      try { const source = record(item, collectionMap.get(item.collectionId || item.collection) || DEFAULT); if (seen.has(source.url) || result.saved.length >= LIMITS.saved) { skipped++; continue; } if(result.saved.some(s=>s.id===source.id))source.id=uid(); result.saved.push(source); seen.add(source.url); } catch { skipped++; }
    }
    for (const raw of Array.isArray(data.packs)?data.packs:[]) { try { const pack=packRecord(raw,{trustedCapture:raw?.provenance==='local_capture'&&raw?.result?.provenance==='local_capture'}); if(!result.saved.some(s=>s.url===pack.url)||result.packs.some(p=>p.url===pack.url)||result.packs.length>=LIMITS.packs) {skipped++;continue;} result.packs.push(pack); } catch { skipped++; } }
    if(result.packs.reduce((sum,p)=>sum+p.bytes,0)>LIMITS.totalPackBytes) { skipped++; result.packs=[]; }
    if (data.version === 3 && !Array.isArray(data.passages)) throw new Error('Missing passage records.');
    const publicLinks = new Set(result.saved.filter(s => s.data_class !== 'private').map(s => s.url));
    const ids = new Set();
    for (const raw of data.passages || []) {
      try {
        const passage = passageRecord(raw);
        if (!publicLinks.has(passage.url) || ids.has(passage.id)) { skipped++; continue; }
        result.passages.push(passage);
        ids.add(passage.id);
      } catch { skipped++; }
    }
    result.version = result.passages.length ? 3 : 2;
    result.revision = Number.isSafeInteger(data.revision) && data.revision >= 0 ? data.revision : 0;
    result.preferences = prefs(data.preferences);
    result.historyEnabled = data.historyEnabled === true;
    result.history = result.historyEnabled && Array.isArray(data.history) ? data.history.filter(h => h && typeof h.query === 'string' && Number.isFinite(h.at)).slice(0,LIMITS.history).map(h => ({query:text(h.query,500),at:h.at,mode:h.mode === 'web' ? 'web' : 'answer',connector_id:text(h.connector_id,120)||'public'})) : [];
    return { data: result, skipped };
  }
  // Keep the original storage key. An older reader refuses v3 instead of
  // loading just its known fields and overwriting the user's passages.
  function serialize(data) {
    const output = {...data};
    if (!data.passages.length) delete output.passages;
    const raw = JSON.stringify(output);
    scanJSON(raw, 'storage');
    return raw;
  }
  class Repository {
    constructor(storage) { this.storage = storage; this.data = blank(); this.undoState = null; this.warning = ''; this.blocked = false; this.rawBackup = ''; this.persistedRaw = null; this.persistedLegacy = null; this.reload(true); }
    reload(migrate = false) {
      this.blocked = false; this.warning = '';
      try {
        const raw = this.storage.getItem(KEY), legacy = this.storage.getItem(LEGACY_KEY), old = raw === null ? legacy : null;
        this.persistedRaw = raw; this.persistedLegacy = legacy;
        if (raw === null && old === null) { this.data = blank(); this.rawBackup = ''; return; }
        const stored = raw === null ? old : raw;
        this.rawBackup = stored;
        const result = normalize(parseJSON(stored,'storage')); this.data = result.data;
        this.blocked = result.skipped > 0;
        this.warning = result.skipped ? `${result.skipped} invalid or excess saved records could not be loaded. The stored original was left intact.` : '';
        if (old !== null && migrate && !result.skipped) {
          const serialized=serialize(this.data);
          if(this.storage.getItem(KEY)!==raw||this.storage.getItem(LEGACY_KEY)!==legacy){this.reload();return;}
          this.storage.setItem(KEY,serialized);this.persistedRaw=serialized;
          this.storage.removeItem(LEGACY_KEY);this.persistedLegacy=null;
        }
      } catch (error) { this.blocked = true; this.warning = 'Local storage needs attention. Export preserves the original stored file; changes are blocked until this is resolved. ' + error.message; }
    }
    checkStorage() {
      // A deletion or a replacement can retain/reset the same numeric revision.
      // Compare the complete persisted snapshot, including an absent key, even
      // if the browser has not delivered the other workspace's storage event.
      if(this.storage.getItem(KEY)!==this.persistedRaw||this.storage.getItem(LEGACY_KEY)!==this.persistedLegacy){
        this.reload();throw new Error('The library changed in another workspace. Your view has been refreshed; review the action again.');
      }
    }
    write(next, undo = false) {
      if (this.blocked) throw new Error('The stored library needs repair. Export its original data before erasing or replacing it.');
      this.checkStorage();
      next = clone(next); next.revision = this.data.revision + 1;
      if (next.saved.length > LIMITS.saved || next.collections.length > LIMITS.collections) throw new Error(`This device supports ${LIMITS.saved} saved links and ${LIMITS.collections} collections. Export or remove items before adding more.`);
      if (next.packs.length>LIMITS.packs || next.packs.reduce((sum,p)=>sum+p.bytes,0)>LIMITS.totalPackBytes) throw new Error('Offline storage allows 12 documents and 3 MiB in total. Remove a stored copy before adding more.');
      if (next.passages.length > LIMITS.passages) throw new Error('This library holds 240 passages. Export and remove older passages to make room.');
      next.version = next.passages.length ? 3 : 2;
      const serialized = serialize(next);
      this.checkStorage();
      try { this.storage.setItem(KEY, serialized); } catch { throw new Error('Nothing was changed. Browser storage is full or unavailable; export your links or free some site storage.'); }
      this.persistedRaw=serialized;
      if (undo) this.undoState = {before:clone(libraryItems(this.data)), after:JSON.stringify(libraryItems(next))};
      this.data = next; this.warning = ''; return this.data;
    }
    setPreferences(changes) { return this.write({...this.data,preferences:prefs({...this.data.preferences,...changes})}); }
    collection(id) { return this.data.collections.find(c => c.id === id); }
    save(source, collectionId = DEFAULT) {
      if (this.data.saved.some(s => s.url === source.url)) return this.data;
      if (!this.collection(collectionId)) collectionId = DEFAULT;
      return this.write({...this.data,saved:[record({...source,id:uid(),savedAt:Date.now()},collectionId),...this.data.saved]},true);
    }
    savePassage(url, selectedText) {
      const passage = passageRecord({id:uid(),url,text:selectedText,at:Date.now()});
      const existing = this.data.saved.find(s => s.url === passage.url);
      if (existing?.data_class === 'private') throw new Error('Choose a public source for this passage.');
      const page = new URL(passage.url);
      const title = page.host + (page.pathname === '/' ? '' : page.pathname);
      const saved = existing ? this.data.saved : [record({url:passage.url,title}), ...this.data.saved];
      return this.write({...this.data,saved,passages:[passage,...this.data.passages]},true);
    }
    editPassage(id, note) {
      const original = this.data.passages.find(item => item.id === id);
      if (!original) throw new Error('This passage is no longer available.');
      const changed = passageRecord({...original,note,importedNote:false});
      return this.write({...this.data,passages:this.data.passages.map(p => p.id === id ? changed : p)},true);
    }
    removePassage(id) {
      return this.write({...this.data,passages:this.data.passages.filter(p => p.id !== id)},true);
    }
    remove(url) {
      return this.write({...this.data, saved:this.data.saved.filter(s=>s.url!==url),
        packs:this.data.packs.filter(p=>p.url!==url), passages:this.data.passages.filter(p=>p.url!==url)},true);
    }
    checkName(name, except) {
      name = text(name,65).trim(); if (!name || Array.from(name).length > 64) throw new Error('Use a collection name between 1 and 64 characters.');
      if (this.data.collections.some(c => c.id !== except && nameKey(c.name) === nameKey(name))) throw new Error('A collection already has that name.'); return name;
    }
    createCollection(name) { const collection = {id:uid(),name:this.checkName(name)}; this.write({...this.data,collections:[...this.data.collections,collection]},true); return collection; }
    renameCollection(id,name) { if (id === DEFAULT) throw new Error('Reading list keeps its default name.'); if (!this.collection(id)) throw new Error('This collection no longer exists.'); name=this.checkName(name,id); return this.write({...this.data,collections:this.data.collections.map(c=>c.id===id?{...c,name}:c)},true); }
    deleteCollection(id, removeSources = false) {
      if (id === DEFAULT) throw new Error('Reading list cannot be deleted.');
      if (!this.collection(id)) throw new Error('This collection no longer exists.');
      const removed = new Set(this.data.saved.filter(s => removeSources && s.collectionId === id).map(s => s.url));
      const saved = this.data.saved.filter(s => !removed.has(s.url)).map(s => s.collectionId === id ? {...s,collectionId:DEFAULT} : s);
      return this.write({...this.data,collections:this.data.collections.filter(c => c.id !== id),saved,
        packs:this.data.packs.filter(p => !removed.has(p.url)),passages:this.data.passages.filter(p => !removed.has(p.url))},true);
    }
    move(url,id) { if (!this.collection(id)) throw new Error('Choose an existing collection.'); return this.write({...this.data,saved:this.data.saved.map(s=>s.url===url?{...s,collectionId:id}:s)},true); }
    undo() { if (!this.undoState) throw new Error('There is no library change to undo.'); if (JSON.stringify(libraryItems(this.data))!==this.undoState.after) throw new Error('The library changed elsewhere. Undo is no longer available.'); const previous=this.undoState.before; this.write({...this.data,...previous}); this.undoState=null; }
    setHistory(enabled) { return this.write({...this.data,historyEnabled:enabled===true,history:enabled?this.data.history:[]}); }
    recordQuery(query,mode,connector_id) { if (!this.data.historyEnabled) return; this.write({...this.data,history:[{query:text(query,500),mode,connector_id,at:Date.now()},...this.data.history.filter(h=>h.query!==query||h.connector_id!==connector_id)].slice(0,LIMITS.history)}); }
    clearHistory() { return this.write({...this.data,history:[]}); }
    searchSaved(query = '', collection = null) {
      const terms = [...new Set(query.trim().toLocaleLowerCase().split(/\s+/).filter(Boolean))];
      const packs = new Map(this.data.packs.map(pack => [pack.url, pack.result.document]));
      return this.data.saved.filter(source => {
        if (collection && source.collectionId !== collection) return false;
        if (!terms.length) return true;
        const passages = this.data.passages.filter(p => p.url === source.url).flatMap(p => [p.text,p.note]);
        const metadata = [source.title, source.url, source.domain, source.snippet, ...passages].join(' ').toLocaleLowerCase();
        const missing = terms.filter(term => !metadata.includes(term));
        if (!missing.length) return true;
        const doc = packs.get(source.url);
        if (!doc) return false;
        const text = [doc.title, ...doc.blocks.map(block => block.text)].join(' ').toLocaleLowerCase();
        return missing.every(term => text.includes(term));
      }).sort((a, b) => b.savedAt - a.savedAt);
    }
    pack(url) { return this.data.packs.find(p=>p.url===url); }
    keepOffline(source,result) { const pack=packRecord({url:source.url,storedAt:Date.now(),result},{trustedCapture:true}); const saved=this.data.saved.some(s=>s.url===source.url)?this.data.saved:[record({...source,id:uid(),savedAt:Date.now()},DEFAULT),...this.data.saved]; return this.write({...this.data,saved,packs:[pack,...this.data.packs.filter(p=>p.url!==source.url)]},true); }
    removeOffline(url) { return this.write({...this.data,packs:this.data.packs.filter(p=>p.url!==url)},true); }
    exportData() {
      const items = clone(libraryItems(this.data));
      const version = items.passages.length ? 3 : 2;
      if (version === 2) delete items.passages;
      return {format:'appa-saved-links-v'+version,schema_version:version,exported_at:new Date().toISOString(),...items};
    }
    previewImport(raw,policy='keep') {
      const file=parseJSON(raw);
      if (!file||!['appa-saved-links-v1','appa-saved-links-v2','appa-saved-links-v3'].includes(file.format)||!Array.isArray(file.saved)||!Array.isArray(file.collections)) throw new Error('Choose an Appa saved-links export (version 1, 2 or 3).');
      if (file.format === 'appa-saved-links-v3' && !Array.isArray(file.passages)) throw new Error('This export is missing its passages.');
      if(!['keep','replace'].includes(policy))throw new Error('Choose whether to keep or replace existing records.');
      const next=clone(this.data),map=new Map(),rejected=[],preview=[],seen=new Set();let duplicates=0,added=0,replaced=0,rejectedCount=0,capacityExceeded=false;
      const reject=message=>{rejectedCount++;if(rejected.length<LIMITS.diagnostics)rejected.push(message);};
      const show=source=>{if(preview.length<LIMITS.saved)preview.push(source);};
      const collectionByName=new Map(next.collections.map(c=>[nameKey(c.name),c]));
      const savedByURL=new Map(next.saved.map((s,i)=>[s.url,i]));
      for(const rawCol of file.collections){
        const name=text(typeof rawCol==='string'?rawCol:rawCol?.name,65).trim();
        if(!name||Array.from(name).length>64){reject('A collection name is empty or longer than 64 characters.');continue;}
        const key=nameKey(name);let col=collectionByName.get(key);
        if(!col){if(next.collections.length>=LIMITS.collections){capacityExceeded=true;reject('Collection capacity would be exceeded. Nothing can be committed.');continue;}col={id:uid(),name};next.collections.push(col);collectionByName.set(key,col);}
        map.set(typeof rawCol==='string'?rawCol:rawCol.id,col.id);map.set(name,col.id);
      }
      for(let index=0;index<file.saved.length;index++){
        const item=file.saved[index];
        try{
          const source=record(item,map.get(item?.collectionId||item?.collection)||DEFAULT,{imported:true});
          if(seen.has(source.url)){duplicates++;continue;}seen.add(source.url);
          const existing=savedByURL.get(source.url);
          if(existing!==undefined){
            duplicates++;
            if(policy==='replace'){source.id=next.saved[existing].id;next.saved[existing]=source;replaced++;show({...source,importStatus:'Replace existing'});}
            else show({...source,importStatus:'Keep existing'});
          }else{
            if(next.saved.length>=LIMITS.saved){capacityExceeded=true;reject('Saved-link capacity would be exceeded. Nothing can be committed.');continue;}
            source.id=uid();savedByURL.set(source.url,next.saved.length);next.saved.push(source);added++;show({...source,importStatus:'Add'});
          }
        }catch(error){reject(`Source ${index+1}: ${error.message}`);}
      }
      let packsAdded=0;
      if (file.packs!==undefined&&!Array.isArray(file.packs)) throw new Error('Offline packs must be an array.');
      const importedPacks=file.packs||[];
      if(importedPacks.length>LIMITS.packs) throw new Error('An import may contain at most 12 offline packs. Nothing was imported.');
      const savedURLs=new Set(next.saved.map(s=>s.url));
      const packIndex=new Map(next.packs.map((p,i)=>[p.url,i]));
      const importedPackURLs=new Set();
      let totalPackBytes=next.packs.reduce((sum,p)=>sum+p.bytes,0);
      for(const rawPack of importedPacks) {
        try {
          const pack=packRecord(rawPack,{imported:true});
          if(!savedURLs.has(pack.url)) throw new Error('The offline pack has no matching saved source.');
          if(importedPackURLs.has(pack.url)) throw new Error('The import repeats this offline source.');
          importedPackURLs.add(pack.url);
          const existing=packIndex.get(pack.url);
          if(existing!==undefined) {
            if(policy==='replace') {
              const nextBytes=totalPackBytes-next.packs[existing].bytes+pack.bytes;
              if(nextBytes>LIMITS.totalPackBytes) {capacityExceeded=true;throw new Error('Total offline storage would exceed 3 MiB.');}
              next.packs[existing]=pack;totalPackBytes=nextBytes;packsAdded++;
            }
          } else {
            if(next.packs.length>=LIMITS.packs) {capacityExceeded=true;throw new Error('Offline-pack capacity reached.');}
            if(totalPackBytes+pack.bytes>LIMITS.totalPackBytes) {capacityExceeded=true;throw new Error('Total offline storage would exceed 3 MiB.');}
            packIndex.set(pack.url,next.packs.length);
            next.packs.push(pack);totalPackBytes+=pack.bytes;packsAdded++;
          }
        } catch(error) { reject('Offline copy: '+error.message); }
      }
      let passagesAdded = 0;
      const publicURLs = new Set(next.saved.filter(s => s.data_class !== 'private').map(s => s.url));
      // Preserve both notes if two copies of a passage evolved independently.
      const identity = p => JSON.stringify([p.url,p.at,p.text,p.note]);
      const known = new Set(next.passages.map(identity));
      for (const raw of file.passages || []) {
        try {
          const passage = passageRecord(raw,true);
          if (!publicURLs.has(passage.url)) throw new Error('No matching public saved source.');
          const key = identity(passage);
          if (known.has(key)) { duplicates++; continue; }
          if (next.passages.length >= LIMITS.passages) {
            capacityExceeded = true;
            throw new Error('The library would exceed 240 passages.');
          }
          next.passages.push(passage);
          known.add(key);
          passagesAdded++;
        } catch (error) { reject('Passage: '+error.message); }
      }
      const packOverflow=next.packs.length>LIMITS.packs||totalPackBytes>LIMITS.totalPackBytes;
      const overflow=capacityExceeded||packOverflow||next.saved.length>LIMITS.saved||next.collections.length>LIMITS.collections;
      return rememberImport(this,{revision:this.data.revision,policy,next,preview,added,replaced,duplicates,rejected,rejectedCount,collectionsAdded:next.collections.length-this.data.collections.length,packsAdded,passagesAdded,overflow,valid:!overflow&&(added+replaced+packsAdded+passagesAdded>0)});
    }
    previewImportFile(file,policy='keep',{signal}={}) {
      // File/Blob is passed to the worker without reading its bytes on the UI
      // thread. There is deliberately no synchronous browser fallback.
      if(typeof Blob==='undefined'||!(file instanceof Blob)||file.size>LIMITS.importBytes)return Promise.reject(new Error('Choose a JSON export no larger than 8 MiB.'));
      if(typeof Worker!=='function')return Promise.reject(new Error('This browser cannot safely prepare an import in the background. Use a browser that supports background workers. Nothing was imported.'));
      const snapshot=this.data;
      return new Promise((resolve,reject)=>{
        let worker,timer,finished=false;
        const finish=(error,preview)=>{
          if(finished)return;finished=true;clearTimeout(timer);signal?.removeEventListener('abort',abort);worker?.terminate();
          if(error)reject(error);else {try{resolve(rememberImport(this,preview));}catch{reject(new Error('The import preview was unreadable. Nothing was imported.'));}}
        };
        const abort=()=>finish(new Error('Import preview canceled. Nothing was imported.'));
        if(signal?.aborted){abort();return;}
        try {
          worker=new Worker(importWorkerURL, {type:'module'});
          worker.onmessage=event=>{
            if(!event.data?.ok){finish(new Error(text(event.data?.error,500)||'The import could not be prepared. Nothing was imported.'));return;}
            if(this.data!==snapshot){finish(new Error('Your library changed while preparing this preview. Review the file again.'));return;}
            finish(null,event.data.preview);
          };
          worker.onerror=()=>finish(new Error('The background import could not run. Nothing was imported.'));
          worker.onmessageerror=()=>finish(new Error('The background import response was unreadable. Nothing was imported.'));
          signal?.addEventListener('abort',abort,{once:true});
          timer=setTimeout(()=>finish(new Error('Import preview exceeded its time limit. Nothing was imported.')),LIMITS.importTimeoutMs);
          worker.postMessage({file,policy,snapshot});
        }catch{finish(new Error('The background import could not start. Nothing was imported.'));}
      });
    }
    commitImport(preview) {
      const plan=preview&&importPlans.get(preview);
      if(!plan||plan.owner!==this||plan.snapshot!==this.data||plan.revision!==this.data.revision)throw new Error('Your library changed after this preview. Review the file again before importing.');
      if(!plan.valid)throw new Error(plan.overflow?'This import would exceed the device’s saved-link, collection, or offline-storage limit.':'There are no new or replacement records to import.');
      const result=this.write(plan.next,true);importPlans.delete(preview);return result;
    }
    erase() { this.checkStorage();try{this.storage.removeItem(KEY);this.storage.removeItem(LEGACY_KEY);}catch{throw new Error('Could not erase local storage. Use the browser’s site-data controls.');}this.persistedRaw=null;this.persistedLegacy=null;this.data=blank();this.undoState=null;this.warning='';this.blocked=false;this.rawBackup=''; }
  }
  return {Repository,packRecord,scanJSON,KEY,LEGACY_KEY,LIMITS,DEFAULT,safeURL,record,blank};
});
