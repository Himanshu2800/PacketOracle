import { chromium } from 'playwright';
import { createServer } from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import assert from 'node:assert/strict';
import os from 'node:os';
import {execFileSync} from 'node:child_process';
const mime={'.html':'text/html','.js':'application/javascript','.json':'application/json','.css':'text/css','.wasm':'application/wasm','.zip':'application/zip'};
const csp="default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'";
const server=createServer(async(req,res)=>{
  try{
    const name=new URL(req.url,'http://localhost').pathname;
    const relative=name==='/'?'index.html':name.slice(1);
    const file=path.resolve('dist',relative);
    if(!file.startsWith(path.resolve('dist')+path.sep))throw Error('invalid path');
    const bytes=await fs.readFile(file);
    res.writeHead(200,{'Content-Type':mime[path.extname(file)]||'application/octet-stream','Content-Security-Policy':csp});res.end(bytes);
  }catch{res.writeHead(404);res.end()}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const origin='http://127.0.0.1:'+server.address().port;
const fixtureDir=await fs.mkdtemp(path.join(os.tmpdir(),'packetoracle-browser-'));
execFileSync(process.env.PYTHON||(process.platform==='win32'?'python':'python3'),['web/make_browser_fixture.py',fixtureDir]);
const browser=await chromium.launch({headless:true});
try{
 const context=await browser.newContext();
 const page=await context.newPage();
 const unexpected=[];
 context.on('request',r=>{if(!r.url().startsWith(origin+'/')||r.method()!=='GET'||r.url().includes('/api/'))unexpected.push(r.method()+' '+r.url())});
 page.on('pageerror',e=>console.error(e));
 await page.goto(origin);
 await page.locator('#connection').filter({hasText:'BROWSER ENGINE READY'}).waitFor();
 const manifest=JSON.parse(await fs.readFile('validation/ctf/synthetic/manifest.json','utf8'));
 const cases=Array.isArray(manifest)?manifest:manifest.cases;
 const first=cases.find(x=>x.category==='plain');
 const capture='validation/ctf/synthetic/'+first.capture;
 await page.locator('[data-mode=ctf]').click();
 await page.locator('#capture').setInputFiles(capture);
 await page.locator('#start').click();
 await page.locator('#case-state').filter({hasText:/^(COMPLETE|FAILED)$/}).waitFor({timeout:180000});
 assert.equal(await page.locator('#case-state').textContent(),'COMPLETE',await page.locator('#output').innerText());
 assert.match(await page.locator('#output').innerText(),/CTF\{/);
 await page.locator('.case-delete').first().click();
 for(const [name,flag] of [['pixel.pcap','CTF{browser_pixel_evidence}'],['ipv6.pcap','CTF{ipv6_extension_evidence}'],['frag4.pcap','CTF{ipv4_fragment_recovered}'],['frag6.pcap','CTF{ipv6_fragment_recovered}']]){
   await page.locator('#capture').setInputFiles(path.join(fixtureDir,name));
   await page.locator('#start').click();
   await page.locator('#case-state').filter({hasText:/^(COMPLETE|FAILED)$/}).waitFor({timeout:180000});
   assert.equal(await page.locator('#case-state').textContent(),'COMPLETE',await page.locator('#output').innerText());
   assert.ok((await page.locator('#output').innerText()).includes(flag),name+': '+await page.locator('#output').innerText());
   assert.doesNotMatch(await page.locator('#output').innerText(),/Pillow absent|pixel analysis requires the local edition/);
   await page.locator('.case-delete').first().click();
 }
 await page.locator('[data-mode=dfir]').click();
 await page.locator('#capture').setInputFiles(path.join(fixtureDir,'coverage.pcap'));
 await page.locator('#start').click();
 await page.locator('#case-state').filter({hasText:/^(COMPLETE|FAILED)$/}).waitFor({timeout:180000});
 assert.equal(await page.locator('#case-state').textContent(),'COMPLETE',await page.locator('#output').innerText());
 assert.match(await page.locator('#output').innerText(),/Evidence SHA-256/);
 assert.match(await page.locator('#output').innerText(),/coverage\.pcap/);
 await page.getByRole('button',{name:'Network evidence',exact:true}).click();
 assert.match(await page.locator('#output').innerText(),/Directional endpoints/);
 await page.getByRole('button',{name:'Capture observations',exact:true}).click();
 assert.match(await page.locator('#output').innerText(),/HTTP attachment headers/);
 await page.getByRole('button',{name:'Coverage',exact:true}).click();
 assert.match(await page.locator('#output').innerText(),/arp/);
 assert.match(await page.locator('#output').innerText(),/Split HTTP headers/);
 await page.getByRole('button',{name:'Grouped findings',exact:true}).click();
 assert.match(await page.locator('#output').innerText(),/HTTP_REPEATED_POST/);
 assert.deepEqual(unexpected,[]);
 console.log('Browser CTF + DFIR + PNG LSB + IPv6 extension + IPv4/IPv6 fragments + split HTTP + coverage/grouped findings passed; no API, upload, or third-party requests observed.');
}finally{await browser.close();await new Promise(r=>server.close(r));await fs.rm(fixtureDir,{recursive:true,force:true})}
