# Lullwire Relay — Copyright (C) 2026 Valentyn Rukhaylo (ALTRU.dev)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Takes the guide's screenshots from the real app: four made-up people on a throwaway relay.
Run docs/screenshots/shoot.sh (needs Go, and Python with Playwright)."""
import os, tempfile
from playwright.sync_api import sync_playwright

U, OUT, CHROME = os.environ['BASE'], os.path.dirname(os.path.abspath(__file__)), os.environ.get('CHROME')
T = tempfile.mkdtemp() + '/'

def page(b, url=U):
    p = b.new_context(bypass_csp=True, viewport={'width': 390, 'height': 780}, device_scale_factor=2, accept_downloads=True).new_page()
    p.on('dialog', lambda d: (print('  (app says: ' + d.message[:90] + ')'), d.accept()))
    p.goto(url); p.wait_for_function("document.body.dataset.setup === 'ready'"); return p

def create(p, name):
    p.fill('#nameIn', name); p.click('#createBtn'); p.click('#dupNew')
    with p.expect_download() as d: p.click('#keySaveBtn')
    d.value.path()
    p.wait_for_selector('#vList:not([hidden]), #vChat:not([hidden])', timeout=20000)

def home(p):
    while p.is_visible('#back'): p.click('#back')

def chat(p, name): home(p); p.click(f'.contact:has-text("{name}")'); p.wait_for_selector('#vChat:not([hidden])')
def say(p, t): p.fill('#txt', t); p.click('#composer .send')
def heard(p, t): p.wait_for_selector(f'.m.in:has-text("{t}")', timeout=70000)

def shot(p, name, height=780):
    p.evaluate("document.activeElement && document.activeElement.blur()"); p.mouse.move(195, 30)
    p.wait_for_function("!document.querySelector('#toast').textContent", timeout=15000); p.wait_for_timeout(500)
    p.screenshot(path=f'{OUT}/{name}.png', clip={'x': 0, 'y': 0, 'width': 390, 'height': height}); print(name)

with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path=CHROME) if CHROME else pw.chromium.launch(channel='chromium')
    M = page(b); M.fill('#nameIn', 'Maya'); shot(M, '01-start'); create(M, 'Maya')
    M.click('#inviteBtn'); M.wait_for_function("document.querySelector('#inviteLink').value.includes('#i=')")
    link = M.input_value('#inviteLink'); M.wait_for_timeout(500); shot(M, '02-invite'); home(M)
    people = {}
    for name, first, answer in (('Grandpa Joe', 'The tomatoes are finally ripe', 'Save me some!'), ('Olena', 'Привіт! Фото вже надсилаю', 'Дякую!'), ('Tom', 'Are we still on for the hike?', 'Yes, Saturday morning')):
        p = people[name] = page(b, link); create(p, name); say(p, first); chat(M, name); heard(M, first); say(M, answer); heard(p, answer); home(M)
    t = people['Tom']; chat(M, 'Tom'); say(t, 'Great. I will bring the map and a spare lamp'); heard(M, 'spare lamp')
    M.click('#trustBar'); M.wait_for_selector('#vSafety:not([hidden])'); shot(M, '03-safety'); M.click('#verifyBtn')
    M.wait_for_timeout(400); chat(M, 'Tom'); say(M, 'Perfect, see you then'); heard(t, 'see you then'); M.wait_for_timeout(1500); shot(M, '04-chat')
    home(M); shot(M, '05-chats')
    M.click('#settingsBtn'); M.wait_for_selector('#vSettings:not([hidden])'); M.click('#recStart'); M.wait_for_function("document.querySelector('#recWords').textContent.trim()"); shot(M, '09-recovery', 640); M.click('#recCancel'); home(M)
    for p in (M, t): p.evaluate('navigator.serviceWorker.ready.then(() => true)'); p.wait_for_timeout(1500); p.context.set_offline(True)
    chat(M, 'Tom'); say(M, 'No signal here. Meet at the north hut at six'); M.wait_for_selector('#handBar:not([hidden])', timeout=20000); M.wait_for_timeout(800); shot(M, '06-no-signal')
    M.click('#handBar'); M.wait_for_function("document.querySelector('#handQR').naturalWidth > 0"); shot(M, '07-hand-over')
    codes, seen = [], set()
    while len(codes) < 2:
        M.click('#handNext'); M.wait_for_timeout(200); alt = M.get_attribute('#handQR', 'alt')
        if alt not in seen: seen.add(alt); f = f'{T}{len(codes)}.png'; M.locator('#handQR').screenshot(path=f); codes.append(f)
    M.click('#handDone'); home(t); t.click('#scanBtn'); t.wait_for_selector('#vScan:not([hidden])')
    for f in codes: t.set_input_files('#scanFile', f); t.wait_for_timeout(900)
    heard(t, 'north hut'); t.wait_for_timeout(500); shot(t, '08-received')
    b.close()
