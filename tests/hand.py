# Lullwire Relay — Copyright (C) 2026 Valentyn Rukhaylo (ALTRU.dev)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Browser test of hand-over, run via tests/run.sh --go --e2e: two people lose their
connection, pass messages by QR picture, file and pasted text, get confirmations back,
reload while offline, and come back online without a message showing twice."""
import base64, os, sys, tempfile
from playwright.sync_api import sync_playwright

U = os.environ['BASE']
CHROME = os.environ.get('CHROME')
SHOTS = os.environ.get('SHOTS')
S = tempfile.mkdtemp() + '/'
errs, failed, dialogs = [], [], []

def check(what, ok):
    print(('  ok   ' if ok else '  FAIL ') + what)
    if not ok: failed.append(what)

def page(b, tag, url=U):
    ctx = b.new_context(bypass_csp=True, viewport={'width': 360, 'height': 740}, accept_downloads=True)
    p = ctx.new_page()
    p.on('pageerror', lambda e: errs.append(tag + ': ' + str(e)))
    p.on('dialog', lambda d: (dialogs.append(d.message), d.accept()))
    p.goto(url)
    p.wait_for_function("document.body.dataset.setup === 'ready'")
    return p

def create(p, name):
    p.fill('#nameIn', name); p.click('#createBtn'); p.click('#dupNew'); p.click('#keyLater')
    p.wait_for_selector('#vList:not([hidden]), #vChat:not([hidden])', timeout=15000)

def home(p):
    while p.is_visible('#back'): p.click('#back')

def chat(p, name):
    home(p); p.click(f'.contact:has-text("{name}")'); p.wait_for_selector('#vChat:not([hidden])')

def say(p, text):
    p.fill('#txt', text); p.click('#composer .send')

def shot(p, name):
    if SHOTS: p.screenshot(path=os.path.join(SHOTS, name + '.png'))

def text_of(p):  # the chat, one line per message
    return p.locator('#msgs li').all_inner_texts()

def hand(p):  # opens Hand over and returns its codes as text
    p.click('#handBar'); p.wait_for_selector('#vHand:not([hidden])'); p.wait_for_function("document.querySelector('#handQR').naturalWidth > 0")
    with p.expect_download() as d: p.click('#handSave')
    f = tempfile.mktemp('.txt', dir=S); d.value.save_as(f); return f

def qr(p):  # the codes on screen, as pictures someone could take
    out, seen = [], set()
    while len(out) < 2:
        p.click('#handNext'); p.wait_for_timeout(200); alt = p.get_attribute('#handQR', 'alt')
        if alt in seen: continue
        seen.add(alt); f = S + 'qr%d.png' % len(out); open(f, 'wb').write(p.locator('#handQR').screenshot()); out.append(f)
    return out

def scan(p, f):
    home(p); p.click('#scanBtn'); p.wait_for_selector('#vScan:not([hidden])')
    for x in (f if isinstance(f, list) else [f]): p.set_input_files('#scanFile', x); p.wait_for_timeout(700)

with sync_playwright() as pw:
    b = pw.chromium.launch(executable_path=CHROME) if CHROME else pw.chromium.launch(channel='chromium')
    A = page(b, 'A'); create(A, 'Alice')
    A.click('#inviteBtn'); A.wait_for_function("document.querySelector('#inviteLink').value.includes('#i=')"); link = A.input_value('#inviteLink')
    B = page(b, 'B', link); create(B, 'Bob')
    say(B, 'hi Alice'); chat(A, 'Bob'); A.wait_for_selector('.m.in:has-text("hi Alice")', timeout=60000)
    say(A, 'hi Bob'); B.wait_for_selector('.m.in:has-text("hi Bob")', timeout=60000); say(B, 'how are you'); A.wait_for_selector('.m.in:has-text("how are you")', timeout=60000)
    check('nothing to hand over while messages get through', not A.is_visible('#handBar'))
    for p in (A, B): p.evaluate('navigator.serviceWorker.ready.then(() => true)'); p.wait_for_timeout(1500); p.context.set_offline(True)

    n0 = len(text_of(B)); say(A, 'Meet at the north gate at six'); A.wait_for_selector('#handBar:not([hidden])', timeout=20000); shot(A, '1-chat')
    f = hand(A); shot(A, '2-hand')
    check('a short message is two codes', A.is_visible('#handNav') and open(f).read().count('LW1M:') == 2)
    check('the code gives nothing away', 'north' not in open(f).read() and 'Bob' not in open(f).read())
    q = qr(A); A.click('#handDone'); A.wait_for_selector('.m.out:has-text("shown as a code, not confirmed yet")')
    scan(B, q); B.wait_for_selector('#vChat:not([hidden]) .m.in:has-text("north gate")', timeout=15000); shot(B, '3-received')
    check('scanned from a screen picture while offline, into the normal chat', len(text_of(B)) == n0 + 1)
    dialogs.clear(); scan(B, q); B.wait_for_timeout(1500)
    check('a second scan adds nothing', any('Nothing new' in d for d in dialogs)); chat(B, 'Alice'); check('and shows nothing twice', len(text_of(B)) == n0 + 1)

    say(B, 'ok, візьми ліхтарик ' + 'і воду ' * 300); B.wait_for_selector('#handBar:not([hidden])'); B.wait_for_function("document.querySelector('#handBarText').textContent.includes('1 message')")
    f = hand(B); n = open(f).read().count('LW1M:'); check(f'a long message and a confirmation take several codes ({n})', n > 2 and B.is_visible('#handNav')); shot(B, '4-several')
    lines = open(f).read().split(); part = S + 'part.txt'; open(part, 'w').write(lines[0])
    dialogs.clear(); scan(A, part); A.wait_for_function("document.querySelector('#scanNote').textContent.includes('Code 1 of')"); check('one code of several: the scanner says what is missing', True)
    for i, l in enumerate(lines[1:]): open(part, 'w').write(l); A.set_input_files('#scanFile', part); A.wait_for_timeout(300)
    A.wait_for_selector('#vChat:not([hidden]) .m.in:has-text("ліхтарик")', timeout=15000)
    A.wait_for_selector('.m.out:has-text("delivered by hand")'); check('the confirmation came back by hand', True); shot(A, '5-delivered')
    check('nothing left to hand over but a confirmation', 'Confirm to Bob' in A.inner_text('#handBar'))

    say(A, 'second'); say(A, 'third'); A.wait_for_function("document.querySelector('#handBarText').textContent.includes('2 messages')")
    A.reload(); A.wait_for_selector('.contact:has-text("Bob")', timeout=20000); chat(A, 'Bob'); A.wait_for_selector('#handBar:not([hidden])'); check('works after a reload while offline', '2 messages' in A.inner_text('#handBar'))
    f = hand(A); t = open(f).read(); B.click('#handDone'); home(B); B.click('#addLinkBtn'); B.fill('#addIn', 'From Alice:\n' + t + '\nbye'); B.click('#addBtn')
    B.wait_for_selector('#vChat:not([hidden]) .m.in:has-text("third")', timeout=15000); check('pasted text works', any('second' in x for x in text_of(B)))

    # Audit of 2026-12-23: a confirmation shown three times without being scanned is still owed.
    chat(B, 'Alice')
    for _ in range(3): B.wait_for_selector('#handBar:not([hidden])'); hand(B); B.click('#handDone'); B.wait_for_selector('#vChat:not([hidden])'); B.wait_for_timeout(300)
    check('the same confirmation is offered three times at most', not B.is_visible('#handBar'))
    chat(A, 'Bob') if not A.is_visible('#handDone') else None

    # Back online: B confirms over the relay; A sends the same messages again by relay.
    A.click('#handDone'); say(A, 'fourth'); A.wait_for_selector('.m.out:has-text("fourth"):has-text("not sent")', timeout=20000)
    A.context.set_offline(False); A.click('.m.out:has-text("third")'); A.wait_for_selector('.m.out:has-text("third"):has-text("sent")', timeout=20000); A.click('.m.out:has-text("fourth")')
    B.context.set_offline(False); B.wait_for_selector('.m.in:has-text("fourth")', timeout=70000); B.wait_for_timeout(3000)
    check('sent again over the relay: still shown once', sum('third' in x for x in text_of(B)) == 1)
    A.wait_for_selector('.m.out:has-text("second"):has-text("delivered by hand")', timeout=100000); check('the confirmation arrived over the relay', True)
    say(B, 'back online'); A.wait_for_selector('.m.in:has-text("back online")', timeout=70000); say(A, 'yes'); B.wait_for_selector('.m.in:has-text("yes")', timeout=70000); check('the chat carries on normally', True)

    # More long messages than fit in one go.
    A.context.set_offline(True)
    for i in range(12): say(A, f'довге {i} ' + 'ї' * 3900); A.wait_for_timeout(150)
    A.wait_for_function("document.querySelector('#handBarText').textContent.includes('12 messages')", timeout=30000)
    f2 = hand(A); n = open(f2).read().count('LW1M:'); check(f'12 long messages: the first ones are shown, the rest follow ({n} codes)', 20 < n <= 70 and 'more will follow' in A.inner_text('#handNote'))
    A.click('#handDone'); A.wait_for_selector('#vChat:not([hidden])'); f3 = hand(A); scan(B, f2); B.wait_for_selector('#vChat:not([hidden]) .m.in:has-text("довге 0")'); scan(B, f3); B.wait_for_timeout(1500); chat(B, 'Alice'); B.wait_for_timeout(1000)
    got = [i for i in range(12) if any(x.startswith(f'довге {i} ') for x in text_of(B))]; check(f'the next hand-over continues with the others ({len(got)} arrived)', len(got) >= 4 and got == list(range(len(got))))
    # One-way: B never answers. Opening it again and again still goes through every message, and comes round again.
    seen_codes = [open(x).read() for x in (f2, f3)]
    for _ in range(6): A.click('#handDone'); A.wait_for_selector('#vChat:not([hidden])'); seen_codes.append(open(hand(A)).read())
    open(S + 'all.txt', 'w').write('\n'.join(seen_codes[2:])); scan(B, S + 'all.txt'); B.wait_for_selector('#vChat:not([hidden]) .m.in:has-text("довге 11")', timeout=30000)
    check('without any confirmation, all 12 can still be handed over', all(any(x.startswith(f'довге {i} ') for x in text_of(B)) for i in range(12)))
    A.click('#handDone'); A.wait_for_selector('#vChat:not([hidden])')
    # A network that swallows everything, then the app is closed while sending.
    A.context.set_offline(False); A.wait_for_timeout(500); A.evaluate("() => { WebSocket.prototype.send = () => {}; const f = window.fetch; window.fetch = (u, o) => String(u).includes('a=send') ? new Promise(() => {}) : f(u, o); }")
    say(A, 'swallowed'); A.wait_for_selector('.m.out:has-text("swallowed"):has-text("sending")'); A.context.set_offline(True); A.reload(); A.wait_for_selector('.contact'); chat(A, 'Bob')
    A.wait_for_selector('.m.out:has-text("swallowed"):has-text("not sent, tap to retry")', timeout=15000); check('a message cut off while sending can be sent again or handed over', A.is_visible('#handBar'))

    # Storage fails halfway through saving a message: nothing is kept, and scanning again shows it once.
    one = hand(A); before = len(text_of(B)); home(B)
    B.evaluate("() => { const p = IDBObjectStore.prototype.put; window.unbreak = () => { IDBObjectStore.prototype.put = p; }; IDBObjectStore.prototype.put = function (v, k) { if (this.name === 'messages') { this.transaction.abort(); throw new DOMException('full', 'QuotaExceededError'); } return p.call(this, v, k); }; }")
    dialogs.clear(); scan(B, one); B.wait_for_timeout(2500); told = any('could not save' in d for d in dialogs)
    B.evaluate('() => unbreak()'); B.reload(); B.wait_for_selector('.contact'); scan(B, one); B.wait_for_selector('#vChat:not([hidden]) .m.in:has-text("swallowed")', timeout=20000)
    check('a failed save says so and loses nothing', told and sum(x.startswith('swallowed') for x in text_of(B)) == 1)

    # A verified contact has no yellow bar: their name leads to the safety code, Block and Delete.
    chat(B, 'Alice'); B.click('#trustBar'); B.click('#verifyBtn'); B.wait_for_selector('#vChat:not([hidden])'); hidden = not B.is_visible('#trustBar')
    B.focus('#titleWrap'); B.keyboard.press('Enter'); B.wait_for_selector('#vSafety:not([hidden])'); by_key = B.is_visible('#blockBtn'); B.click('#back'); B.click('#titleWrap'); B.wait_for_selector('#vSafety:not([hidden])')
    check('the name at the top opens a verified contact, by touch and keyboard', hidden and by_key and B.is_visible('#deleteReqBtn'))
    B.click('#back'); B.wait_for_selector('#vChat:not([hidden])'); home(B); B.click('#titleWrap'); check('and does nothing elsewhere', B.is_visible('#vList'))

    C = page(b, 'C'); create(C, 'Carol'); dialogs.clear(); scan(C, f); C.wait_for_timeout(2000)
    check('someone else cannot read them', any('someone else' in d for d in dialogs) and C.locator('.contact').count() == 0)
    check('nothing runs off a 360 px screen', all(p.evaluate('document.documentElement.scrollWidth <= innerWidth') for p in (A, B, C)))
    check('no script errors ' + str(errs[:2] or ''), not errs)
    b.close()
if failed: sys.exit(1)
