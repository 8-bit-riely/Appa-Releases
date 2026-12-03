'use strict';
window.addEventListener('DOMContentLoaded',async () => {
  if(document.documentElement.dataset.appaReady!=='true'||typeof AppaLibrary?.Repository!=='function'
      ||!document.querySelector('#query')||!window.trustedTypes||typeof require!=='undefined'
      ||typeof process!=='undefined'||window.appaNavigation) return;
  if(typeof verifyNativeImport!=='undefined'&&verifyNativeImport) {
    const repository=new AppaLibrary.Repository({getItem:()=>null});
    const sample=repository.exportData();
    sample.saved.push({url:'https://example.com/',title:'Appa import check'});
    const result=await repository.previewImportFile(new Blob([JSON.stringify(sample)]));
    if(!result.valid||result.added!==1)return;
  }
  await fetch('/native/ready',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
});
