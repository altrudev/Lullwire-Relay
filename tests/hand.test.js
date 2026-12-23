// Lullwire Relay — Copyright (C) 2026 Valentyn Rukhaylo (ALTRU.dev)
// SPDX-License-Identifier: AGPL-3.0-or-later
// Hand-over: envelopes carried as codes, damaged and mixed-up codes, replays, and the same
// message arriving both by hand and through a relay.
//   node tests/hand.test.js
const path = require('path');
const N = require(path.join(__dirname, '..', 'web', 'app.js'));
const O = require(path.join(__dirname, 'fixtures', 'app-0.8.2', 'app.js'));
const qrcode = require(path.join(__dirname, '..', 'web', 'vendor', 'qrcode.js'));
const jsQR = require(path.join(__dirname, '..', 'web', 'vendor', 'jsQR.js'));
const R = 'https://relay.lullwire.com/3vqqujvzzb/relay.php';
let fails = 0; const ok = (c, m) => { console.log((c ? '  ok   ' : '  FAIL ') + m); if (!c) fails++; };
const same = (a, b) => a.length === b.length && a.every((x, i) => N.hex(x) === N.hex(b[i]));
const bytes = n => { const b = new Uint8Array(n); for (let i = 0; i < n; i += 65536) b.set(N.rand(Math.min(65536, n - i)), i); return b; };
const view = p => ({ pub: p, sessions: {}, active: null });
const msg = (txt, id) => ({ t: 'msg', id, txt, ts: Date.now() });
const read = async (H, me, c, env) => { const i = await H.openOuter(me, env); const m = await H.decryptFrom(me, c, i); await H.takeCard(c, i.b, i.r, i.q); return m; };
const refused = async p => { try { await p; return false; } catch { return true; } };
function scan(text) { // through a real QR code image and the app's own reader
  const q = qrcode(0, 'L'); q.addData(text, 'Alphanumeric'); q.make();
  const n = q.getModuleCount(), k = 5, W = (n + 8) * k, d = new Uint8ClampedArray(W * W * 4).fill(255);
  for (let y = 0; y < n * k; y++) for (let x = 0; x < n * k; x++) if (q.isDark(Math.floor(y / k), Math.floor(x / k))) { const o = ((y + 4 * k) * W + x + 4 * k) * 4; d[o] = d[o + 1] = d[o + 2] = 0; }
  const r = jsQR(d, W, W); return { text: r && r.data, modules: n };
}
(async () => {
  let good = true;
  for (const sizes of [[1], [605], [605, 605, 2141], [N.HAND_PIECE - 4], [N.HAND_PIECE - 3], [40000], [93, 5, 9000, 1]]) {
    const e = sizes.map(bytes), codes = N.handCodes(e), r = new N.HandReader().add(codes.join('\n'));
    const h = new N.HandReader(); let got = []; for (const c of [...codes].reverse()) got.push(...h.add(c).envelopes);
    if (!same(r.envelopes, e) || !same(got, e) || r.damaged) good = false;
  }
  ok(good, 'bundles come back whole, in one go or code by code in any order');
  const e = [bytes(1200)], codes = N.handCodes(e), h = new N.HandReader();
  ok(h.add(codes[0]).have === 1 && h.add(codes[0]).have === 1 && h.add(codes[1]).of === 3 && same(h.add(codes[2]).envelopes, e) && !h.add(codes[0]).of, 'progress is counted, repeats are ignored, finished bundles stay finished');
  ok(same(new N.HandReader().add('Hi!\r\n> ' + codes.map(c => c.replace(/(.{70})/g, '$1\r\n> ')).join('\r\n> ') + '\r\nSee you\r\nALICE').envelopes, e), 'line breaks, quote marks and text around the codes are fine');
  let missed = 0; const c0 = codes[2];
  for (let i = 5; i < c0.length; i += 7) { const x = new N.HandReader().add(c0.slice(0, i) + (c0[i] === 'A' ? 'B' : 'A') + c0.slice(i + 1)); if (!x.damaged || x.of) missed++; }
  ok(missed === 0, 'a misread letter is noticed');
  let threw = false; try { for (const t of ['', 'LW1M:', 'LW1M:AAAAAAAA', c0.slice(0, 90), 'LW1M:'.repeat(20000), 'LW1M:' + 'A '.repeat(100000), 'LW1M:' + 'A'.repeat(1e6)]) if (new N.HandReader().add(t).envelopes.length) threw = true; } catch { threw = true; }
  ok(!threw, 'nonsense gives nothing and does not crash');
  const mix = new N.HandReader(), a1 = N.handCodes([bytes(800)]), many = Array.from({ length: 40 }, () => N.handCodes([bytes(800)])[0]);
  mix.add(a1[0]); for (const m of many) mix.add(m); ok(mix.bundles.size <= 8, 'unfinished bundles are limited');

  const A = await N.newIdentity('Alice', R), B = await N.newIdentity('Bob', R), aB = view(B.pub), bA = view(A.pub);
  await N.takeCard(aB, B.box, B.relay, await N.makeCard(B));
  const first = N.handCodes([await N.sealFor(aB, await N.encryptInner(A, aB, msg('first ever', '01')), N.padHand)]);
  ok((await read(N, B, bA, new N.HandReader().add(first.join('\n')).envelopes[0])).txt === 'first ever', 'a conversation can start by hand (post-quantum opening, ' + first.length + ' codes)');
  ok((await read(N, A, aB, await N.encryptFor(B, bA, msg('hello back', '02')))).txt === 'hello back' && aB.sessions[aB.active].pq, 'the relay carries on the same v5 session');
  await read(N, B, bA, await N.encryptFor(A, aB, msg('x', '03'))); await read(N, A, aB, await N.encryptFor(B, bA, msg('y', '04')));
  const inner = await N.encryptInner(A, aB, msg('Meet at the north gate at six', '05')), hand = N.handCodes([await N.sealFor(aB, inner, N.padHand)]), s = hand.map(scan);
  ok(hand.length === 2 && s.every((x, i) => x.text === hand[i]), 'a short message is two QR codes (' + s[0].modules + ' x ' + s[0].modules + ') that the app reads back');
  const relayCopy = await N.sealFor(aB, inner), handCopy = new N.HandReader().add(s.map(x => x.text).join('\n')).envelopes[0];
  ok(N.hex(relayCopy.slice(0, 65)) !== N.hex(handCopy.slice(0, 65)), 'the relay copy and the carried copy share nothing visible');
  const before = structuredClone(bA);
  ok((await read(N, B, bA, handCopy)).txt.startsWith('Meet') && await refused(read(N, B, bA, relayCopy)) && await refused(read(N, B, bA, handCopy)), 'by hand first: the relay copy and a second scan are refused');
  ok((await read(N, B, before, relayCopy)).txt.startsWith('Meet') && await refused(read(N, B, before, handCopy)), 'by relay first: the carried copy is refused');
  const E = await N.newIdentity('Eve', R); ok(await refused(N.openOuter(E, handCopy)), 'someone else cannot open it');
  const bad = handCopy.slice(); bad[300] ^= 1; ok(await refused(N.openOuter(B, bad)), 'a changed envelope is refused');
  ok(N.innerUsable(aB, inner) && !N.innerUsable(view(B.pub), inner) && !N.innerUsable({ ...aB, pqSeen: true }, { ...inner, v: 4 }), 'a kept message is re-encrypted when its session is gone or weaker than v5');
  const uk = await N.sealFor(aB, await N.encryptInner(A, aB, msg('ї'.repeat(4000), '06')), N.padHand), uc = N.handCodes([uk]);
  ok((await read(N, B, bA, new N.HandReader().add(uc.join(' ')).envelopes[0])).txt.length === 4000, 'the longest message (4,000 Ukrainian letters) takes ' + uc.length + ' codes');
  // From the audit of 2026-12-23.
  {
    const S = await N.newIdentity('Sam', R), T = await N.newIdentity('Tia', R), sT = view(T.pub), tS = view(S.pub);
    await N.takeCard(sT, T.box, T.relay, await N.makeCard(T));
    const late = await N.sealFor(sT, await N.encryptInner(S, sT, msg('late code', '11')), N.padHand); // opens a session, not scanned yet
    await new Promise(r => setTimeout(r, 5));
    const sT2 = view(T.pub); await N.takeCard(sT2, T.box, T.relay, await N.makeCard(T)); // Sam moves to a new device and resets
    await read(N, T, tS, await N.encryptFor(S, sT2, { t: 'reset', id: '12', ts: Date.now() }));
    ok((await read(N, T, tS, late)).txt === 'late code', 'a code from before a reset can still be read');
    ok((await read(N, S, sT2, await N.encryptFor(T, tS, msg('reply', '13')))).txt === 'reply', '...and replies still reach the new device');
    ok(await refused(read(N, T, tS, late)), '...once');
  }
  {
    const e = [bytes(1200)], c = N.handCodes(e), d = N.HandReader.decode(c[1].slice(5)), forge = (i, n, piece) => { // a code with the same bundle id
      const A32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', b = Uint8Array.from([...d.subarray(0, 4), i, n, ...piece]); let k = 0xFFFF;
      for (const x of b) { k ^= x << 8; for (let j = 0; j < 8; j++) k = k & 0x8000 ? ((k << 1) ^ 0x1021) & 0xFFFF : (k << 1) & 0xFFFF; }
      let o = '', v = 0, m = 0; for (const x of [...b, k >> 8, k & 255]) { v = (v << 8) | x; m += 8; while (m >= 5) { o += A32[(v >>> (m - 5)) & 31]; m -= 5; } v &= (1 << m) - 1; } return 'LW1M:' + o + (m ? A32[(v << (5 - m)) & 31] : '');
    };
    let all = true; for (const f of [forge(0, 1, bytes(50)), forge(0, 1, [0, 0, 0, 5, 1, 2, 3, 4, 5]), forge(1, 3, bytes(440)), forge(0, 9, bytes(440))]) {
      for (const order of [[f, ...c], [c[0], f, ...c]]) { const r = new N.HandReader(); let got = []; for (const x of [...order, ...c]) got.push(...r.add(x).envelopes); if (!got.some(x => N.hex(x) === N.hex(e[0]))) all = false; }
    }
    ok(all, 'forged codes with the same id cannot keep the real ones from being read');
    const w = N.handCodes([bytes(100)])[0], h1 = new N.HandReader().add(w + '\n' + c[0]), h2 = new N.HandReader().add(c[0] + '\n' + w);
    ok(h1.envelopes.length === 1 && h1.of === 3 && h2.envelopes.length === 1 && h2.of === 3, 'missing codes are reported in either order');
    ok(new N.HandReader().add(forge(0, 3, bytes(20))).damaged === 1, 'a piece of the wrong length is refused');
    ok(new N.HandReader().add(forge(0, 1, [0, 0, 1, 0, 7])).damaged === 1 && !new N.HandReader().add(forge(0, 1, [0, 0, 1, 0, 7])).envelopes.length, 'an envelope longer than its bundle is refused');
    const t = Date.now(); new N.HandReader().add('LW1M:' + 'A '.repeat(2e6)); ok(Date.now() - t < 1000, 'a crafted 4 MB paste does not freeze the app');
  }
  // An app from before hand-over reads the same envelopes and ignores the confirmation.
  const C = await O.newIdentity('Old', R), cA = view(A.pub), aC = view(C.pub); await N.takeCard(aC, C.box, C.relay, await O.makeCard(C));
  ok((await read(O, C, cA, await N.sealFor(aC, await N.encryptInner(A, aC, msg('to 0.8.2', '07'))))).txt === 'to 0.8.2', 'an 0.8.2 app reads a kept message sent later over the relay');
  if (fails) { console.log(fails + ' failed'); process.exit(1); }
})();
