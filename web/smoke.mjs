import { chromium } from 'playwright';
import { createServer } from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import assert from 'node:assert/strict';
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
const browser=await chromium.launch({headless:true});
try{
 const context=await browser.newContext();
 const page=await context.newPage();
 const unexpected=[];
 context.on('request',r=>{if(!r.url().startsWith(origin+'/')||r.method()!=='GET'||r.url().includes('/api/'))unexpected.push(r.method()+' '+r.url())});
 page.on('pageerror',e=>console.error(e));
 await page.goto(origin);
 await page.waitForFunction(()=>document.querySelector('#connection')?.textContent==='BROWSER ENGINE READY');
 const manifest=JSON.parse(await fs.readFile('validation/ctf/synthetic/manifest.json','utf8'));
 const cases=Array.isArray(manifest)?manifest:manifest.cases;
 const first=cases.find(x=>x.category==='plain');
 const capture='validation/ctf/synthetic/'+first.capture;
 await page.locator('[data-mode=ctf]').click();
 await page.locator('#capture').setInputFiles(capture);
 await page.locator('#start').click();
 await page.waitForFunction(()=>['COMPLETE','FAILED'].includes(document.querySelector('#case-state').textContent),{},{timeout:180000});
 assert.equal(await page.locator('#case-state').textContent(),'COMPLETE',await page.locator('#output').innerText());
 assert.match(await page.locator('#output').innerText(),/CTF\{/);
 await page.locator('[data-mode=dfir]').click();
 await page.locator('#capture').setInputFiles(capture);
 await page.locator('#start').click();
 await page.waitForFunction(()=>['COMPLETE','FAILED'].includes(document.querySelector('#case-state').textContent),{},{timeout:180000});
 assert.equal(await page.locator('#case-state').textContent(),'COMPLETE',await page.locator('#output').innerText());
 assert.match(await page.locator('#output').innerText(),/Evidence SHA-256/);
 assert.deepEqual(unexpected,[]);
 console.log('Browser CTF + DFIR passed; no API, upload, or third-party requests observed.');
}finally{await browser.close();await new Promise(r=>server.close(r))}
