"""Optional local Playwright smoke test. Run from repository root with a free port 8765."""
from pathlib import Path
from playwright.sync_api import sync_playwright, expect
import os, subprocess,sys, time, urllib.request,tempfile
root=Path.cwd(); out=root/'validation/gui'; out.mkdir(parents=True,exist_ok=True); fixture=root/'validation/ctf/synthetic/01-plain.pcap'
sys.path.insert(0,str(root)); from ctf.generate_fixtures import pcap,packet
p=subprocess.Popen([sys.executable,'-m','console','--port','8765'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
try:
 for _ in range(100):
  try:
   urllib.request.urlopen('http://127.0.0.1:8765/',timeout=.2);break
  except OSError:time.sleep(.1)
 else:raise RuntimeError('Server not reachable')
 with tempfile.TemporaryDirectory() as d,sync_playwright() as pw:
  testfile=Path(d)/'network-demo.pcap';pcap(testfile,[packet(b'CTF{gui_demo}')]+[packet(b'',proto=6,dport=i+100,flags=2) for i in range(20)])
  browser=pw.chromium.launch(headless=True, executable_path=os.environ.get("CHROMIUM_EXECUTABLE")); page=browser.new_page(viewport={'width':1440,'height':980}); errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
  page.goto('http://127.0.0.1:8765/');expect(page.locator('#connection')).to_contain_text('LOCAL API ONLINE');page.screenshot(path=str(out/'home.png'),full_page=True)
  # Exercise real drag/drop using DataTransfer with capture bytes.
  page.get_by_role('button',name='CTF solver').click()
  payload=list(fixture.read_bytes())
  page.locator('#drop').evaluate('(el, bytes) => {const dt = new DataTransfer();dt.items.add(new File([new Uint8Array(bytes)],"drag-demo.pcap",{type:"application/octet-stream"}));el.dispatchEvent(new DragEvent("drop",{dataTransfer:dt,bubbles:true,cancelable:true}));}',payload)
  expect(page.locator('#file-title')).to_have_text('drag-demo.pcap');page.locator('#question').fill('Find the hidden flag');page.locator('#start').click();expect(page.locator('#case-state')).to_have_text('COMPLETE',timeout=15000);expect(page.locator('.answer strong')).to_contain_text('CTF{27364oasn4m9v1vkky}');page.get_by_role('button',name='Flags & evidence').click();expect(page.locator('.table-wrap')).to_contain_text('CTF{27364oasn4m9v1vkky}');page.screenshot(path=str(out/'ctf.png'),full_page=True)
  with page.expect_download() as dl:page.locator('#download').click()
  assert dl.value.suggested_filename=='forensic-report.json'
  print('PASS: CTF drag-and-drop, evidence, report download')
  page.get_by_role('button',name='Forensic analysis').click();page.locator('#capture').set_input_files(str(testfile));page.locator('#start').click();expect(page.locator('#case-state')).to_have_text('COMPLETE',timeout=15000);page.get_by_role('button',name='Threat findings').click();expect(page.locator('.table-wrap')).to_contain_text('PORT_SCAN');page.screenshot(path=str(out/'dfir.png'),full_page=True);page.get_by_role('button',name='Packet explorer').click();expect(page.locator('.table-wrap')).to_contain_text('UDP');page.get_by_role('button',name='SIEM exports').click()
  with page.expect_download() as dl:page.get_by_role('button',name='Download wazuh').click()
  assert dl.value.suggested_filename=='wazuh.ndjson';print('PASS: DFIR, packet explorer, SIEM export')
  page.get_by_role('button',name='Live monitoring').click();page.locator('#capture').set_input_files(str(testfile));page.locator('#window').fill('30');page.locator('#start').click();expect(page.locator('#case-state')).to_have_text('COMPLETE',timeout=15000);page.get_by_role('button',name='Live alerts').click();expect(page.locator('.table-wrap')).to_contain_text('PORT_SCAN');page.screenshot(path=str(out/'live.png'),full_page=True);print('PASS: live replay with real alerts')
  assert not errors,errors
  print('PASS: no uncaught browser errors');browser.close()
finally:
 p.terminate();p.wait(timeout=10)
