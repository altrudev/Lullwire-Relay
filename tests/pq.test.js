// Lullwire Relay — Copyright (C) 2026 Valentyn Rukhaylo (ALTRU.dev)
// SPDX-License-Identifier: AGPL-3.0-or-later
// Protocol v5 (post-quantum): v5 between two 0.9 apps, compatibility with 0.8.2 in both
// directions, downgrade and tampering refusals, "harvest now, decrypt later", invite size and QR.
//   node tests/pq.test.js
const path = require('path');
const N = require(path.join(__dirname, '..', 'web', 'app.js'));
const O = require(path.join(__dirname, 'fixtures', 'app-0.8.2', 'app.js')); // the frozen 0.8.2 core
const qrcode = require(path.join(__dirname, '..', 'web', 'vendor', 'qrcode.js'));
const jsQR = require(path.join(__dirname, '..', 'web', 'vendor', 'jsQR.js'));
const R = 'https://relay.lullwire.com/3vqqujvzzb/relay.php';
let fails = 0, n = 0; const ok = (c, m) => { n++; console.log((c ? '  ok   ' : '  FAIL ') + m); if (!c) fails++; };
const view = p => ({ pub: p, sessions: {}, active: null });
const rejects = async p => { try { await p; return false; } catch { return true; } };
const msg = txt => ({ t: 'msg', txt, ts: Date.now() });
async function recv(H, me, book, env) {
  const inner = await H.openOuter(me, env);
  const c = book[inner.f] || (book[inner.f] = view(inner.f));
  const m = await H.decryptFrom(me, c, inner);
  await H.takeCard(c, inner.b, inner.r, inner.q);
  return { m, inner, c };
}
async function contact(H, of, who) { const c = view(who.pub); const q = await H.makeCard(who); return { c, ok: await H.takeCard(c, who.box, who.relay, q), q }; }

(async () => {
  console.log('v5 between two 0.9 apps');
  {
    const A = await N.newIdentity('Alice', R), B = await N.newIdentity('Bob', R);
    const { c: aB, ok: took, q } = await contact(N, A, B);
    ok(took && q.k && q.k.length === 1579 && q.kg && aB.card.k === q.k, 'a 0.9 card carries a signed ML-KEM-768 key and is taken');
    const first = await N.encryptFor(A, aB, msg('pq hello'));
    const fi = await N.openOuter(B, first);
    ok(fi.v === 5 && typeof fi.h.kc === 'string' && N.b64d(fi.h.kc).length === 1088, 'the opening is v5 and carries a 1088-byte ML-KEM ciphertext');
    const bBook = {};
    const r1 = await recv(N, B, bBook, first);
    ok(r1.m.txt === 'pq hello' && r1.c.sessions[fi.s].pq, 'Bob opens it on a post-quantum session');
    const aBook = { [B.pub]: aB };
    const back = await recv(N, A, aBook, await N.encryptFor(B, r1.c, msg('pq reply')));
    ok(back.m.txt === 'pq reply' && back.inner.v === 5 && back.inner.h.kc === undefined, 'the reply is v5 and no longer carries the opening fields');
    const m = []; for (let i = 0; i < 5; i++) m.push(await N.encryptFor(A, aB, msg('o' + i)));
    const got = []; for (const i of [4, 1, 3, 0, 2]) got.push((await recv(N, B, bBook, m[i])).m.txt);
    ok(got.join() === 'o4,o1,o3,o0,o2', 'out-of-order delivery on a v5 session');
    let good = true;
    for (let i = 0; i < 20; i++) {
      const [s, sc, r, rb] = i % 2 ? [B, bBook[A.pub], A, aBook] : [A, aB, B, bBook];
      if ((await recv(N, r, rb, await N.encryptFor(s, sc, msg('t' + i)))).m.txt !== 't' + i) good = false;
    }
    ok(good, '20 alternating turns on a v5 session');

    console.log('Harvest now, decrypt later');
    // An attacker who later breaks P-256 knows every classical private key, including Bob's
    // identity key and prekey. Without Bob's ML-KEM secret the recorded opening stays closed.
    const rec = await N.encryptFor(A, view(B.pub), msg('x')); // (v2: no card) just to have Alice's contact fresh
    const A2 = await N.newIdentity('Alice2', R); const { c: a2B } = await contact(N, A2, B);
    const recorded = await N.encryptFor(A2, a2B, msg('recorded today'));
    const quantumBob = { ...B, spks: B.spks.map(k => ({ ...k, kem: N.b64e(N.rand(64)) })) }; // all P-256 keys, wrong ML-KEM secret
    ok(await rejects(recv(N, quantumBob, {}, recorded)), 'every P-256 key without the ML-KEM secret cannot read a recorded v5 opening');
    ok((await recv(N, B, {}, recorded)).m.txt === 'recorded today', 'the real Bob can');
    void rec;
  }

  console.log('Downgrade and tampering');
  {
    const A = await N.newIdentity('Alice', R), B = await N.newIdentity('Bob', R);
    const { c: aB, q } = await contact(N, A, B);
    // A later card, properly signed by Bob, but without the v5 half (as an attacker who strips
    // it, or an app rolled back to 0.8.2, would present). It must be refused: that is a downgrade.
    const oldStyle = { ...B, card: null, spks: [{ pub: B.spks[0].pub, t: q.t + 1, jwk: B.spks[0].jwk, priv: B.spks[0].priv }] };
    const later = await O.makeCard(oldStyle); // the 0.8.2 core signs a card with no ML-KEM key
    ok(later && !later.k && later.t > q.t && !(await N.takeCard(aB, B.box, B.relay, later)), 'once a contact offered ML-KEM, a newer card without it is refused');
    const C = await N.newIdentity('Carol', R); const qc = await N.makeCard(C);
    const swapped = { ...qc, k: q.k }; // Carol's card with Bob's KEM key swapped in
    ok(!(await N.takeCard(view(C.pub), C.box, C.relay, swapped)), 'a card with a swapped ML-KEM key is refused');
    const cut = { ...qc, k: qc.k.slice(0, -4) + 'AAAA' };
    ok(!(await N.takeCard(view(C.pub), C.box, C.relay, cut)), 'a card with a damaged ML-KEM key is refused');
    // a v5 opening with its ciphertext stripped, or a v4 label on a v5 session, is refused
    const D = await N.newIdentity('Dave', R); const { c: dB } = await contact(N, D, B);
    const env = await N.encryptFor(D, dB, msg('x'));
    const inner = await N.openOuter(B, env);
    const noKc = { ...inner, h: { ...inner.h } }; delete noKc.h.kc;
    ok(await rejects(N.decryptFrom(B, view(D.pub), noKc)), 'a v5 opening without its ML-KEM ciphertext is refused');
    ok(await rejects(N.decryptFrom(B, view(D.pub), { ...inner, v: 4 })), 'a v5 opening relabelled v4 is refused');
    const fakeKc = { ...inner, h: { ...inner.h, kc: N.b64e(N.rand(1088)) } };
    ok(await rejects(N.decryptFrom(B, view(D.pub), fakeKc)), 'a v5 opening with a different ML-KEM ciphertext is refused');
    ok((await N.decryptFrom(B, view(D.pub), inner)).txt === 'x', 'the untouched opening still decrypts');
  }

  console.log('Stripped invite (audit finding): the downgrade ends at the first reply');
  {
    // An attacker who can edit the invite removes &k= and kg: what's left is a valid v4 card
    // (0.8.2 compatibility means this can't be told apart). The first messages are classical;
    // the inviter's first reply must move the new contact to post-quantum for good.
    let stayedClassical = 0, learnedKey = 0, trials = 20;
    for (let i = 0; i < trials; i++) {
      const A = await N.newIdentity('Alice', R), B = await N.newIdentity('Bob', R);
      const qa = await N.makeCard(A); const { k, kg, ...stripped } = qa;
      const bA = view(A.pub); await N.takeCard(bA, A.box, A.relay, stripped);
      const aBook = {}, bBook = { [A.pub]: bA };
      const first = await recv(N, A, aBook, await N.encryptFor(B, bA, msg('first')));
      if (first.inner.v !== 4) stayedClassical += 100; // the opening itself is classical: expected
      await recv(N, B, bBook, await N.encryptFor(A, aBook[B.pub], msg('reply')));
      const next = await recv(N, A, aBook, await N.encryptFor(B, bA, msg('after reply')));
      if (next.inner.v !== 5) stayedClassical++;
      await recv(N, B, bBook, await N.encryptFor(A, aBook[B.pub], msg('card again')));
      if (bA.card.k === qa.k) learnedKey++;
    }
    ok(stayedClassical === 0, 'after the inviter\'s first reply the new contact is on v5 (' + (trials - stayedClassical) + '/' + trials + ' trials)');
    ok(learnedKey === trials, 'and then takes the inviter\'s genuine card with its ML-KEM key (' + learnedKey + '/' + trials + ')');
  }

  console.log('0.9 and 0.8.2 together (v4, both directions)');
  {
    const neu = await N.newIdentity('New', R), old = await O.newIdentity('Old', R);
    const nq = await N.makeCard(neu), oq = await O.makeCard(old);
    const oN = view(neu.pub), nO = view(old.pub);
    ok(await O.takeCard(oN, neu.box, neu.relay, nq), '0.8.2 accepts a 0.9 card (it ignores the ML-KEM half)');
    ok(await N.takeCard(nO, old.box, old.relay, oq) && !nO.card.k, '0.9 accepts a 0.8.2 card (no ML-KEM key)');
    const nBook = { [old.pub]: nO }, oBook = { [neu.pub]: oN };
    const m1 = await N.encryptFor(neu, nO, msg('to old'));
    const r1 = await recv(O, old, oBook, m1);
    ok(r1.m.txt === 'to old' && r1.inner.v === 4, '0.9 -> 0.8.2 speaks v4');
    const r2 = await recv(N, neu, nBook, await O.encryptFor(old, oN, msg('to new')));
    ok(r2.m.txt === 'to new' && r2.inner.v === 4, '0.8.2 -> 0.9 is read');
    let good = true;
    for (let i = 0; i < 10; i++) {
      const a = await recv(N, neu, nBook, await O.encryptFor(old, oN, msg('o' + i)));
      const b = await recv(O, old, oBook, await N.encryptFor(neu, nO, msg('n' + i)));
      if (a.m.txt !== 'o' + i || b.m.txt !== 'n' + i) good = false;
    }
    ok(good, 'a mixed 0.8.2 / 0.9 conversation keeps working');

    console.log('0.8.2 contact updates to 0.9 mid-conversation');
    // The old contact's account, loaded by the new app: its prekey gains an ML-KEM half.
    const upgraded = { ...old, spks: old.spks.map(k => ({ ...k })) };
    ok(await N.rotatePrekeys(upgraded) && upgraded.spks[0].kem && upgraded.spks.length === 2 && !upgraded.spks[1].kem, 'on update a new prekey with an ML-KEM key is made (the old one is kept for mail on its way)');
    const uq = await N.makeCard(upgraded);
    const before = nO.active;
    const r3 = await recv(N, neu, nBook, await N.encryptFor(upgraded, oN, msg('updated')));
    ok(r3.m.txt === 'updated' && nO.card.k === uq.k, 'the updated contact\'s card (now with ML-KEM) is taken from its message');
    const env = await N.encryptFor(neu, nO, msg('now post-quantum'));
    const r4 = await recv(N, upgraded, oBook, env);
    ok(r4.m.txt === 'now post-quantum' && r4.inner.v === 5 && r4.inner.h.kc && nO.active !== before, 'the next message opens a fresh v5 session');
    const r5 = await recv(N, neu, nBook, await N.encryptFor(upgraded, oN, msg('pq back')));
    ok(r5.m.txt === 'pq back' && r5.inner.v === 5, 'and the conversation continues on it');
  }

  console.log('Invites and QR');
  {
    const A = await N.newIdentity('Val Rukhaylo', R), q = await N.makeCard(A);
    const o = { p: A.pub, b: A.box, r: R, n: A.name, k: N.b64e(N.rand(12)), q, j: '3a78aewdfgtkwyhw' };
    const link = N.encodeInvite('https://relay.lullwire.com/3vqqujvzzb/', o);
    ok(link.length < 2500 && /&k=[A-Za-z0-9_-]{1579}$/.test(link), 'a v5 invite link is ' + link.length + ' characters, with the ML-KEM key after the encoded part');
    const back = N.decodeInvite(link);
    ok(back.q.k === q.k && await N.takeCard(view(A.pub), back.b, back.r, back.q), 'the invite decodes and its card verifies, ML-KEM key included');
    const oldView = (() => { const m = link.match(/#i=([A-Za-z0-9_-]+)/); return JSON.parse(Buffer.from(m[1], 'base64url')); })();
    ok(await O.takeCard(view(A.pub), oldView.b, oldView.r, oldView.q), 'a 0.8.2 app reads the same invite (it stops at the &)');
    const cutOff = N.decodeInvite(link.slice(0, link.indexOf('&k=')));
    ok(!(await N.takeCard(view(A.pub), cutOff.b, cutOff.r, cutOff.q)), 'an invite with its ML-KEM key cut off is refused as damaged (no quiet downgrade)');
    const tampered = link.slice(0, -10) + 'AAAAAAAAAA';
    ok(!(await N.takeCard(view(A.pub), N.decodeInvite(tampered).b, N.decodeInvite(tampered).r, N.decodeInvite(tampered).q)), 'an invite whose ML-KEM key was changed is refused');
    // The app's own QR encoder and decoder, as on screen: 4 pixels per module, with a quiet zone.
    const qr = qrcode(0, 'L'); qr.addData(link); qr.make();
    const mods = qr.getModuleCount(), px = 4, quiet = 4, size = (mods + 2 * quiet) * px;
    const img = new Uint8ClampedArray(size * size * 4).fill(255);
    for (let y = 0; y < mods; y++) for (let x = 0; x < mods; x++) if (qr.isDark(y, x))
      for (let dy = 0; dy < px; dy++) for (let dx = 0; dx < px; dx++) { const i = (((y + quiet) * px + dy) * size + (x + quiet) * px + dx) * 4; img[i] = img[i + 1] = img[i + 2] = 0; }
    const read = jsQR(img, size, size);
    ok(read && read.data === link, 'the QR code (' + mods + 'x' + mods + ' modules) is read back by the app\'s scanner');
    // a little noise, as a camera adds
    for (let i = 0; i < img.length; i += 4) { const v = Math.max(0, Math.min(255, img[i] + (Math.random() - 0.5) * 120)); img[i] = img[i + 1] = img[i + 2] = v; }
    const noisy = jsQR(img, size, size);
    ok(noisy && noisy.data === link, 'and still read with camera-like noise');
  }

  console.log('Never fall back after v5');
  {
    const DAY = 864e5;
    const A = await N.newIdentity('Alice', R), B = await N.newIdentity('Bob', R);
    const { c: aB } = await contact(N, A, B);
    const bBook = {};
    const { c: bA } = await recv(N, B, bBook, await N.encryptFor(A, aB, msg('pq first')));
    ok(bA.pqSeen, 'Bob records that Alice speaks v5');
    // Alice restored from her backup: Bob is a bare contact again, with no card.
    const fresh = Object.assign(view(B.pub), { box: B.box, relay: B.relay });
    const reset = await N.encryptFor(A, fresh, msg('reset'));
    ok((await N.openOuter(B, reset)).v !== 5, 'a restored app (no card yet) writes classical');
    ok((await recv(N, B, bBook, reset)).m.txt === 'reset', 'its message is still read, not refused (refusing would lock it out)');
    const stale = structuredClone(bA); stale.card.t = Date.now() - 50 * DAY;
    const before = JSON.stringify(stale);
    let code = null; try { await N.encryptFor(B, stale, msg('x')); } catch (e) { code = e.code; }
    ok(code === N.NEEDS_FRESH_CARD && JSON.stringify(stale) === before, 'with a 50-day-old card Bob refuses to send (never classical) and changes nothing');
    const reply = await N.encryptFor(B, bA, msg('welcome back'));
    const ri = await N.openOuter(A, reply);
    ok(ri.v === 5 && ri.q && ri.q.k, 'Bob answers v5, with his card');
    const aBook = { [B.pub]: fresh };
    ok((await recv(N, A, aBook, reply)).m.txt === 'welcome back', 'the restored app reads it');
    ok((await N.openOuter(B, await N.encryptFor(A, fresh, msg('back')))).v === 5, 'and is back on v5');
    const older = structuredClone(bA); older.sessions = {}; older.active = null; older.card.t = Date.now() - 30 * DAY;
    const o = await N.encryptFor(B, older, msg('older card'));
    ok((await N.openOuter(A, o)).v === 5 && (await recv(N, A, { [B.pub]: aB }, o)).m.txt === 'older card', 'a 30-day-old card still starts v5, and it is read');
    const tooOld = structuredClone(bA); tooOld.sessions = {}; tooOld.active = null; tooOld.card.t = Date.now() - 43 * DAY;
    code = null; try { await N.encryptFor(B, tooOld, msg('x')); } catch (e) { code = e.code; }
    ok(code === N.NEEDS_FRESH_CARD && N.PQ_START_LIMIT === 42 * DAY, 'at 43 days (inside the 3-day margin) it refuses');
    const never = structuredClone(tooOld); never.pqSeen = false;
    ok((await N.openOuter(A, await N.encryptFor(B, never, msg('x')))).v !== 5, 'a contact that never spoke v5 still gets classical, as before');
  }

  console.log(fails ? fails + ' of ' + n + ' FAILED' : 'all ' + n + ' passed'); process.exit(fails ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
