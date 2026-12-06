"""Isolated frontend animation test. No localhost navigation or real API calls.
The browser uses fixture API responses to exercise the actual shipped JavaScript.
Use tools/gui_smoke.py for end-to-end HTTP/worker testing on a permitted machine.
"""
import os, re, json
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
root=Path(__file__).resolve().parents[1]; static=root/'console/static'
html=(static/'index.html').read_text(encoding='utf-8')
css=(static/'style.css').read_text(encoding='utf-8'); js=(static/'app.js').read_text(encoding='utf-8')
html=html.replace('<link rel="stylesheet" href="/style.css">','<style>'+css+'</style>').replace('<script defer src="/app.js"></script>','')
fixture="""window.mockOffline=false;window.fetch=async (url)=>{if(window.mockOffline)throw Error('fixture offline');const data=url.endsWith('/capabilities')?{interfaces:['eth0'],scapy:false,tshark:false,pillow:true,geoip2:false,max_upload_mib:128}:[];return new Response(JSON.stringify(data),{headers:{'Content-Type':'application/json'}})};"""
with sync_playwright() as pw:
 browser=pw.chromium.launch(headless=True,executable_path=os.environ.get('CHROMIUM_EXECUTABLE'))
 page=browser.new_page(viewport={'width':1440,'height':980},reduced_motion='no-preference');errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
 page.set_content(html);page.add_script_tag(content=fixture);page.add_script_tag(content=js)
 expect(page.locator('#connection')).to_have_text('LOCAL API ONLINE')
 expect(page.locator('#parser option[value=auto]')).to_have_text('Automatic (using native parser)')
 sweep=page.locator('.radar-sweep'); get=lambda:sweep.evaluate('e=>getComputedStyle(e).transform')
 a=get();page.wait_for_timeout(550);b=get();assert a!=b,(a,b)
 page.locator('#motion-toggle').click();page.wait_for_timeout(100);a=get();page.wait_for_timeout(300);assert a==get();expect(page.locator('#motion-toggle')).to_have_text('Resume motion')
 page.locator('#motion-toggle').click();page.wait_for_timeout(300);assert get()!=a
 assert re.fullmatch(r'\d{2}:\d{2}:\d{2} UTC',page.locator('#utc-clock').inner_text())
 page.evaluate('window.mockOffline=true');expect(page.locator('#connection')).to_have_text('LOCAL API OFFLINE',timeout=6000);expect(page.locator('#start')).to_be_disabled()
 page.evaluate('window.mockOffline=false');expect(page.locator('#connection')).to_have_text('LOCAL API ONLINE',timeout=6000);expect(page.locator('#start')).to_be_enabled()
 page.get_by_role('button',name='Live monitoring').click();expect(page.locator('#interface-mode')).to_be_disabled()
 page.evaluate("""()=>{const e=trafficChart([{window:1,complete:true,stats:{parsed:12}},{window:2,complete:false,stats:{parsed:27}}]);document.getElementById('output').replaceChildren(e)}""")
 expect(page.locator('.traffic-chart .point')).to_have_count(2);expect(page.locator('.traffic-chart .point.incomplete')).to_have_count(1);expect(page.locator('.traffic-chart')).to_contain_text('27 parsed packets')
 page.get_by_role('button',name='CTF solver').click();expect(page.locator('#mode-ctf')).to_be_visible();expect(page.locator('#tls')).to_be_disabled()
 page.get_by_role('button',name='Forensic analysis').click();expect(page.locator('#mode-dfir')).to_be_visible()
 assert not errors,errors
 out=os.environ.get('MOTION_SCREENSHOT');
 if out:page.screenshot(path=out,full_page=True)
 page.emulate_media(reduced_motion='reduce');assert sweep.evaluate('e=>getComputedStyle(e).animationName')=='none'
 print('PASS: rotating SVG sweep; pause/resume; UTC clock; API offline/reconnect UI with fixture responses; capability restrictions; real-value chart rendering; workspace navigation; reduced motion; no uncaught JavaScript errors.')
 browser.close()
