// Format 3 (Abe-Ohkubo-Suzuki ring) specifics. test-mixed.js --format=3
// covers round trips and tampering over mixed key types.
const { load, test, assert, rejects, summary } = require('./harness');
const { makeKey } = require('./fixtures');
const Z = load();

(async () => {
  console.log('Format 3');
  const keys = [makeKey('ed25519'), makeKey('p256'), makeKey('rsa'), makeKey('ed25519')];
  const entries = [];
  for (let i = 0; i < keys.length; i++) entries.push({ login: 'u' + i, userId: 500 + i, key: (await Z.prepareKey(keys[i].pub)).key });
  const priv = (i) => Z.parsePrivateKey(keys[i].priv);

  await test('one-key ring signs and verifies', async () => {
    const b = await Z.signRing('solo', '2026-12-02', [entries[0]], await priv(0), 3);
    assert(b.v === 3, 'version');
    await Z.verifyRing(Z.dearmor(Z.armor(b)));
  });

  await test('two-key ring, either signer', async () => {
    for (const i of [0, 1]) await Z.verifyRing(Z.dearmor(Z.armor(await Z.signRing('pair', '2026-12-02', entries.slice(0, 2), await priv(i), 3))));
  });

  await test('proof is 16 bytes shorter per key than format 2', async () => {
    const b2 = await Z.signRing('m', '2026-12-02', entries, await priv(0), 2);
    const b3 = await Z.signRing('m', '2026-12-02', entries, await priv(0), 3);
    assert(b2.proof.length - b3.proof.length === 16 * (entries.length - 1), b2.proof.length + ' ' + b3.proof.length);
  });

  await test('message, date, login and version changes are rejected', async () => {
    const b = await Z.signRing('original', '2026-12-02', entries, await priv(2), 3);
    const fresh = () => Z.dearmor(Z.armor(b));
    let x = fresh(); x.msg = 'changed'; await rejects(Z.verifyRing(x));
    x = fresh(); x.signed_at = '2026-12-03'; await rejects(Z.verifyRing(x));
    x = fresh(); x.ring[1] = { ...x.ring[1], login: 'someone' }; await rejects(Z.verifyRing(x));
    x = fresh(); x.v = 2; await rejects(Z.verifyRing(x));
  });

  await test('a format 3 proof relabeled as format 2 fails', async () => {
    const b3 = await Z.signRing('m', '2026-12-02', entries, await priv(1), 3);
    const bytes = Z.b64dec(Z.armor(b3).split('\n').slice(1, -1).join(''));
    bytes[0] = 2;
    await rejects((async () => Z.verifyRing(Z.dearmor('-----BEGIN ZEBRASIGN SIGNATURE-----\n' + Z.b64enc(bytes) + '\n-----END ZEBRASIGN SIGNATURE-----')))());
  });

  await test('reordering the ring fails', async () => {
    const b = await Z.signRing('m', '2026-12-02', entries, await priv(3), 3);
    const x = Z.dearmor(Z.armor(b));
    x.ring = x.ring.slice(1).concat(x.ring.slice(0, 1));
    await rejects(Z.verifyRing(x));
  });

  await test('both formats verify side by side', async () => {
    for (const f of [2, 3]) await Z.verifyRing(Z.dearmor(Z.armor(await Z.signRing('m', '2026-12-02', entries, await priv(0), f))));
  });

  await test('signing with an unknown format is refused', async () => {
    await rejects(Z.signRing('m', '2026-12-02', entries, await priv(0), 4));
  });

  summary();
})();
