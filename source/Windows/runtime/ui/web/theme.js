/* Runs before CSS to apply a local appearance choice without a theme flash. */
(function () {
  'use strict';
  function apply(preferences) {
    const p=preferences||{};const theme=p.theme||'gunmetal';
    document.documentElement.dataset.theme=theme==='system'?(matchMedia('(prefers-color-scheme: light)').matches?'paper':'gunmetal'):theme;
    document.documentElement.dataset.contrast=p.contrast?'strong':'normal';
    document.documentElement.dataset.motion=p.motion==='reduce'?'reduce':'system';
    document.documentElement.dataset.density=p.density==='compact'?'compact':'comfortable';
    document.documentElement.style.setProperty('--reader-size',(Math.max(16,Math.min(24,Number(p.readerSize)||18))/16)+'rem');
    const meta=document.querySelector('meta[name="theme-color"]');if(meta)meta.content=document.documentElement.dataset.theme==='paper'?'#f5f1e8':'#17191c';
  }
  globalThis.AppaTheme={apply};
  try{apply(JSON.parse(localStorage.getItem('appa.library.v2')||'{}').preferences);}catch{apply();}
})();
