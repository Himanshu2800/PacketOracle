'use strict';
const LIMIT=128*1024*1024;
const local=(p)=>new URL(p,self.location.href).href;
self.onmessage=async({data})=>{
  try{
    const {capture,intel,options}=data;
    if(!(capture instanceof Blob)||!capture.size||capture.size>LIMIT)throw Error('Capture must be 1 byte to 128 MiB');
    if(intel&&(!(intel instanceof Blob)||intel.size>2*1024*1024))throw Error('IOC feed exceeds 2 MiB');
    if(!['dfir','ctf'].includes(options.mode))throw Error('Offline analysis only');
    importScripts(local('runtime/pyodide.js'));
    const py=await loadPyodide({indexURL:local('runtime/')});
    if(options.mode==='ctf'&&options.stego)await py.loadPackage('pillow');
    const [sources,entry]=await Promise.all([
      fetch(local('engine.json')).then(r=>{if(!r.ok)throw Error('Engine unavailable');return r.json()}),
      fetch(local('browser_engine.py')).then(r=>{if(!r.ok)throw Error('Browser adapter unavailable');return r.text()})
    ]);
    py.FS.mkdirTree('/engine');
    for(const [name,content] of Object.entries(sources)){
      const p='/engine/'+name;
      py.FS.mkdirTree(p.slice(0,p.lastIndexOf('/')));
      py.FS.writeFile(p,content);
    }
    py.FS.mkdirTree('/case');
    py.FS.writeFile('/case/capture.pcap',new Uint8Array(await capture.arrayBuffer()));
    if(intel)py.FS.writeFile('/case/intel.json',new Uint8Array(await intel.arrayBuffer()));
    py.FS.writeFile('/case/options.json',JSON.stringify(options));
    py.runPython(entry);
    const report=py.FS.readFile('/case/report.json',{encoding:'utf8'});
    const preview=py.FS.readFile('/case/preview.json',{encoding:'utf8'});
    const artifacts={};let total=0;const transfers=[];
    if(py.FS.analyzePath('/case/artifacts').exists){
      for(const name of py.FS.readdir('/case/artifacts')){
        if(!/^[a-f0-9]{64}\.(zip|pdf|png|jpg|gz|bin)$/.test(name))continue;
        const bytes=py.FS.readFile('/case/artifacts/'+name);
        total+=bytes.byteLength;
        if(total>32*1024*1024)throw Error('Recovered artifact budget exceeded');
        const buffer=bytes.slice().buffer;
        artifacts[name]=buffer;transfers.push(buffer);
      }
    }
    self.postMessage({ok:true,report:JSON.parse(report),preview:JSON.parse(preview),artifacts},transfers);
  }catch(e){self.postMessage({ok:false,error:String(e?.message||e).slice(0,2000)})}
};
