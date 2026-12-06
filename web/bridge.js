'use strict';
(() => {
  const cases=new Map(), MAX=128*1024*1024, MAX_CASES=2;
  const workerURL=new URL('analysis-worker.js',document.baseURI);
  const response=v=>new Response(JSON.stringify(v),{headers:{'Content-Type':'application/json'}});
  const view=c=>({id:c.id,name:c.name,mode:c.mode,status:c.status,created:c.created,error:c.error,has_capture:!!c.capture||c.status==='complete',has_tls:false,has_intel:!!c.intel});
  const details=c=>({...view(c),report:c.report,preview:c.preview});
  function finish(c,status,error=null){
    if(c.worker)c.worker.terminate();
    clearTimeout(c.timer);c.worker=null;c.timer=null;c.capture=null;c.intel=null;c.status=status;c.error=error;
  }
  function start(c,opts){
    if(c.status!=='draft'||!c.capture)throw Error('Choose a capture first');
    if([...cases.values()].some(x=>x.status==='running'))throw Error('Only one active investigation per tab');
    if(!['ctf','dfir'].includes(opts.mode)||opts.tls||opts.geoip)throw Error('Browser edition supports offline DFIR and CTF only');
    c.mode=opts.mode;c.status='running';
    const w=new Worker(workerURL);c.worker=w;
    w.onmessage=({data})=>{
      if(c.worker!==w)return;
      if(data.ok){c.report=data.report;c.preview=data.preview;c.artifacts=data.artifacts;finish(c,'complete')}
      else finish(c,'failed',data.error||'Analysis failed');
    };
    w.onerror=()=>finish(c,'failed','Browser worker failed. Try a smaller capture or the local edition.');
    c.timer=setTimeout(()=>finish(c,'failed','Browser analysis exceeded 180 seconds. Try a smaller capture or the local edition.'),180000);
    w.postMessage({capture:c.capture,intel:c.intel,options:{...opts,capture_name:c.name,parser:'native',tls:false,geoip:false}});
  }
  function siem(report,format){
    const rows=[];
    for(const e of report.timeline)for(const f of e.findings){
      const row={event_id:e.finding_id+':'+f.rule,timestamp:e.start_utc,evidence_sha256:report.evidence?.sha256,source_ip:e.source,destination_ip:e.destination,source_port:e.source_port,destination_port:e.destination_port,protocol:e.protocol.toLowerCase(),rule:f.rule,severity:f.severity,score:f.score,reason:f.reason,technique:f.candidate_attack_technique,metrics:f.metrics,intel_matches:e.intel_matches||[],dataset:'pcap.triage'};
      if(format==='elastic-bulk')rows.push(JSON.stringify({index:{_index:'pcap-triage',_id:row.event_id}}));
      if(format==='ecs'||format==='elastic-bulk'){
        const source={ip:row.source_ip},destination={ip:row.destination_ip};
        if(row.source_port!=null)source.port=row.source_port;if(row.destination_port!=null)destination.port=row.destination_port;
        rows.push(JSON.stringify({'@timestamp':row.timestamp,ecs:{version:'8.11.0'},event:{id:row.event_id,kind:'alert',category:['network'],type:['info'],dataset:'pcap.triage',reason:row.reason},source,destination,network:{transport:row.protocol},rule:{name:row.rule},pcap:{evidence_sha256:row.evidence_sha256,score:row.score,severity:row.severity,candidate_attack_technique:row.technique,metrics:row.metrics,intel_matches:row.intel_matches}}));
      }else rows.push(JSON.stringify(row));
    }
    return new Response(rows.join('\n')+(rows.length?'\n':''),{headers:{'Content-Type':'application/x-ndjson'}});
  }
  async function request(url,opt={}){
    // These are in-memory routes, never forwarded to fetch or a backend.
    const u=new URL(url,location.origin),method=opt.method||'GET',p=u.pathname.split('/').filter(Boolean);
    if(p[0]!=='api')throw Error('Unknown local route');
    if(p[1]==='capabilities')return response({max_upload_mib:128,scapy:false,tshark:false,geoip2:false,pillow:true,interfaces:[],max_cases:MAX_CASES});
    if(p[1]!=='cases')throw Error('Unknown local route');
    if(p.length===2){
      if(method==='GET')return response([...cases.values()].reverse().map(view));
      if(method==='POST'){
        if(cases.size>=MAX_CASES)throw Error('Two cases per tab; delete an existing case first.');
        const c={id:crypto.randomUUID(),name:'Untitled investigation',mode:null,status:'draft',created:Date.now()/1000,error:null};
        cases.set(c.id,c);return response(view(c));
      }
    }
    const c=cases.get(p[2]);if(!c)throw Error('Case not found');
    if(p.length===3&&method==='GET')return response(details(c));
    if(p.length===3&&method==='DELETE'){finish(c,'stopped');cases.delete(c.id);return response({deleted:true})}
    if(p[3]==='upload'&&method==='PUT'){
      if(c.status!=='draft')throw Error('Case is no longer editable');
      const f=opt.body;
      if(!(f instanceof Blob)||!f.size)throw Error('Empty or invalid file');
      if(p[4]==='capture'){
        if(f.size>MAX)throw Error('Capture exceeds 128 MiB');
        const magic=Array.from(new Uint8Array(await f.slice(0,4).arrayBuffer())).map(x=>x.toString(16).padStart(2,'0')).join('');
        if(!['d4c3b2a1','a1b2c3d4','4d3cb2a1','a1b23c4d','0a0d0d0a'].includes(magic))throw Error('Not a supported PCAP/PCAPNG file');
        c.capture=f;c.name=(f.name||'capture.pcap').slice(0,200);
      }else if(p[4]==='intel'){
        if(f.size>2*1024*1024)throw Error('IOC feed exceeds 2 MiB');
        c.intel=f;
      }else throw Error('TLS key uploads are local-only');
      return response(view(c));
    }
    if(p[3]==='start'&&method==='POST'){start(c,JSON.parse(opt.body));return response(details(c))}
    if(p[3]==='stop'&&method==='POST'){if(c.status!=='running')throw Error('Case is not running');finish(c,'stopped');return response(view(c))}
    if(c.status!=='complete')throw Error('Completed report required');
    if(p[3]==='download'&&p[4]==='report')return response(c.report);
    if(p[3]==='artifacts'&&Object.hasOwn(c.artifacts||{},p[4]))return new Response(c.artifacts[p[4]],{headers:{'Content-Type':'application/octet-stream'}});
    if(p[3]==='export'&&c.mode==='dfir'&&['ecs','elastic-bulk','wazuh','sentinel'].includes(p[4]))return siem(c.report,p[4]);
    throw Error('Unknown local route');
  }
  window.PacketOracleBrowser=Object.freeze({request});
})();
