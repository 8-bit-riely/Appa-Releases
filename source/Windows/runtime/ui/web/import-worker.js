'use strict';
// Disposable import process. No network, localStorage, or write authority.
// The page terminates it on completion, cancellation, or a fixed deadline.
import './library.js';
let started=false;
self.onmessage=async event=>{
  if(started)return;started=true;
  try {
    const {file,policy,snapshot}=event.data;
    if(!(file instanceof Blob)||file.size>AppaLibrary.LIMITS.importBytes)throw new Error('Choose a JSON export no larger than 8 MiB.');
    const repository=new AppaLibrary.Repository({getItem:()=>null});
    repository.data=snapshot;
    const raw=await file.text();
    // previewImport runs the complete structural scanner before JSON.parse.
    // The response contains only bounded sanitized records and diagnostics;
    // the raw input and discarded exporter fields never return to the page.
    const preview=repository.previewImport(raw,policy);
    self.postMessage({ok:true,preview});
  }catch(error){self.postMessage({ok:false,error:String(error.message||'The import could not be prepared.').slice(0,500)});}
};
