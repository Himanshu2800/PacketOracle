import fs from 'node:fs/promises';
import path from 'node:path';
import { createHash } from 'node:crypto';
const out='dist';
await fs.rm(out,{recursive:true,force:true});
await fs.mkdir(out,{recursive:true});
const copy=(a,b)=>fs.copyFile(a,path.join(out,b));
let html=await fs.readFile('console/static/index.html','utf8');
function replace(s,a,b){if(!s.includes(a))throw new Error('Build source changed: '+a);return s.replace(a,b)}
html=replace(html,'<meta name="console-token" content="__TOKEN__">','<meta name="console-token" content="browser-only"><meta name="referrer" content="no-referrer">');
html=replace(html,'href="/style.css"','href="./style.css"');
html=replace(html,'<script defer src="/app.js"></script>','<script defer src="./bridge.js"></script><script defer src="./app.js"></script>');
html=replace(html,'<button class="nav" data-mode="live">','<button class="nav" data-mode="live" hidden disabled>');
html=replace(html,'Local-only workspace','Browser-only workspace');
html=replace(html,'Evidence stays on this machine.','Files stay in this browser tab. No capture uploads.');
html=replace(html,'Choose a workspace and provide a capture, or select an authorized live interface.','Select DFIR or CTF and choose a capture from your device.');
html=replace(html,'PACKETORACLE // LOCAL INVESTIGATION TOOL','PACKETORACLE // PRIVATE BROWSER ANALYSIS');
html=replace(html,'<label>Packet parser<select','<label hidden>Packet parser<select');
html=replace(html,'<label class="check"><input type="checkbox" id="geoip">','<label class="check" hidden><input type="checkbox" id="geoip">');
html=replace(html,'<label>Optional TLS session key log','<label hidden>Optional TLS session key log');
html=replace(html,'<p class="muted" id="tls-note">','<p class="muted" id="tls-note" hidden>');
html=replace(html,'Inspect image steganography','Inspect PNG pixels and image metadata');
await fs.writeFile(path.join(out,'index.html'),html);
let js=await fs.readFile('console/static/app.js','utf8');
const begin=js.indexOf('async function api('),end=js.indexOf('async function json(',begin);
if(begin<0||end<0)throw Error('Console API boundary changed');
js=js.slice(0,begin)+'async function api(url,opt={}){return window.PacketOracleBrowser.request(url,opt)}\n'+js.slice(end);
js=js.replaceAll('LOCAL API ONLINE','BROWSER ENGINE READY').replaceAll('LOCAL API OFFLINE','BROWSER ENGINE OFFLINE').replaceAll('Local API unavailable:','Browser engine unavailable:').replaceAll('Uploading local evidence...','Preparing evidence in browser...').replaceAll('Choose a workspace and provide a capture, or select an authorized live interface.','Select DFIR or CTF and choose a capture from your device.').replaceAll('Saved capture | read-only case','Local case | read-only results').replaceAll('Upload a capture and start.','Choose a capture and start.');
const capStart=js.indexOf('async function loadCapabilities()'),capEnd=js.indexOf("$('refresh-interfaces').onclick",capStart);
if(capStart<0||capEnd<0)throw Error('Console capabilities boundary changed');
js=js.slice(0,capStart)+`async function loadCapabilities(){cap=await json('/api/capabilities');capsLoaded=true;connection(true);$('parser').value='native';$('geoip').disabled=true;$('tls').disabled=true;$('interface-mode').disabled=true;$('deps').replaceChildren(node('span','Native Python / WebAssembly','good'),node('span','No capture upload','good'),node('div','Runtime loads on first analysis. Two cases per tab; refresh or delete to clear. Native live capture, TLS decryption and GeoIP are local-only. Image pixel extraction uses the bundled Pillow runtime.'))}
`+js.slice(capEnd);
await fs.writeFile(path.join(out,'app.js'),js);
await copy('console/static/style.css','style.css');
await fs.appendFile(path.join(out,'style.css'),'\n[hidden]{display:none!important}\n');
await copy('web/bridge.js','bridge.js');
await copy('web/analysis-worker.js','analysis-worker.js');
await copy('web/browser_engine.py','browser_engine.py');
const engine={};
const paths=['console/__init__.py','console/worker.py','core/__init__.py','core/evidence.py','core/behavior_metadata.py','core/capture_observations.py','core/ftp_observations.py','core/network_names.py','core/network_evidence.py','core/http_upload_evidence.py','core/tls_cadence.py','core/tcp_payload_cadence.py','core/feature_engine.py','core/flow_manager.py','core/http_metadata.py','core/intel.py','core/report_generator.py','core/sessions.py','core/threat_detector.py','ctf/__init__.py','ctf/capture.py','ctf/native_decode.py','core/http_stream.py','core/triage_groups.py','ctf/engine.py','ctf/header_channels.py','ctf/stego.py','ctf/wireless.py','tools/export_siem.py'];
for(const p of paths)engine[p]=await fs.readFile(p,'utf8');
await fs.writeFile(path.join(out,'engine.json'),JSON.stringify(engine));
await fs.mkdir(path.join(out,'runtime'));
const packageRoot='node_modules/pyodide';
for(const name of ['pyodide.js','pyodide.asm.js','pyodide.asm.wasm','python_stdlib.zip','pyodide-lock.json'])await copy(path.join(packageRoot,name),path.join('runtime',name));
for(const name of ['LICENSE','LICENSE.txt','LICENSE.md'])try{await copy(path.join(packageRoot,name),path.join('runtime',name))}catch(e){if(e.code!=='ENOENT')throw e}
// Vendor only the required wheels from the pinned Pyodide distribution.
// Their SHA-256 digests come from the bundled runtime lockfile.
const lock=JSON.parse(await fs.readFile(path.join(packageRoot,'pyodide-lock.json'),'utf8'));
const version=JSON.parse(await fs.readFile(path.join(packageRoot,'package.json'),'utf8')).version;
const packages=lock.packages, seen=new Set();
async function vendor(name){
  name=name.toLowerCase().replaceAll('_','-');
  if(seen.has(name))return;
  seen.add(name);
  const pkg=packages[name]||Object.values(packages).find(p=>p.name?.toLowerCase().replaceAll('_','-')===name);
  if(!pkg)throw Error('Missing Pyodide package '+name);
  for(const dep of pkg.depends||[])await vendor(dep);
  const file=pkg.file_name;
  if(!/^[A-Za-z0-9_.+-]+$/.test(file)||!/^[a-f0-9]{64}$/i.test(pkg.sha256||''))throw Error('Invalid locked package metadata '+name);
  let bytes;
  try{bytes=await fs.readFile(path.join(packageRoot,file))}
  catch(e){
    if(e.code!=='ENOENT')throw e;
    const res=await fetch('https://cdn.jsdelivr.net/pyodide/v'+version+'/full/'+file,{signal:AbortSignal.timeout(60000)});
    if(!res.ok)throw Error('Unable to vendor '+name+': HTTP '+res.status);
    bytes=Buffer.from(await res.arrayBuffer());
  }
  if(createHash('sha256').update(bytes).digest('hex')!==pkg.sha256.toLowerCase())throw Error('Wheel digest mismatch '+name);
  await fs.writeFile(path.join(out,'runtime',file),bytes);
}
await vendor('pillow');
await copy('LICENSE','LICENSE');
console.log('Built browser-only PacketOracle in dist/');
