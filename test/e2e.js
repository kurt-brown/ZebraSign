const { need, load } = require('./harness');
const Z = load();
// End-to-end in Chrome with a fake GitHub API. Usage: node test/e2e.js
const path = require('path');
const fs = require('fs');
const { chromium } = need('playwright');
const { makeKey } = require('./fixtures');

const alice = makeKey('ed25519', { passphrase: 'zebra crossing', cipher: 'aes256-ctr' });
const alice2 = makeKey('ed25519');
const bob = makeKey('p256');
const carol = makeKey('rsa');
const USERS = {
  alice: { id: 583231, auth: [alice2.pub], signing: [alice.pub] },
  bob: { id: 1024025, auth: [bob.pub], signing: [] },
  carol: { id: 66, auth: [carol.pub], signing: [] },
  dave: { id: 912, auth: [], signing: ['sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIEX/dQ0v4127bEo8eeG1EV0ApO2lWbSnN6RWusn/NjqIAAAABHNzaDo='] },
};
const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=', 'base64');
let requests = 0;

async function route(r) {
  const url = new URL(r.request().url());
  if (url.host === 'avatars.githubusercontent.com') return r.fulfill({ status: 200, contentType: 'image/png', body: PNG });
  requests++;
  const json = (status, body) => r.fulfill({ status, contentType: 'application/json', headers: { 'access-control-allow-origin': '*' }, body: JSON.stringify(body) });
  let m;
  if ((m = /^\/users\/([^/]+)$/.exec(url.pathname))) {
    const u = USERS[m[1].toLowerCase()];
    return u ? json(200, { login: m[1].toLowerCase(), id: u.id }) : json(404, { message: 'Not Found' });
  }
  if ((m = /^\/user\/(\d+)$/.exec(url.pathname))) {
    const e = Object.entries(USERS).find(([, u]) => u.id === Number(m[1]));
    return e ? json(200, { login: e[0], id: e[1].id }) : json(404, {});
  }
  if ((m = /^\/users\/([^/]+)\/(keys|ssh_signing_keys)$/.exec(url.pathname))) {
    const u = USERS[m[1].toLowerCase()];
    if (!u) return json(404, {});
    return json(200, (m[2] === 'keys' ? u.auth : u.signing).map((key, i) => ({ id: i + 1, key })));
  }
  return json(404, {});
}

const fail = (m) => { console.log('  FAIL ' + m); process.exitCode = 1; };
const ok = (m) => console.log('  ok  ' + m);

(async () => {
  const browser = await chromium.launch({ ...(process.env.CHROME ? { executablePath: process.env.CHROME } : {}), args: ['--no-sandbox'] });
  const ctx = await browser.newContext({ viewport: { width: 900, height: 1200 }, acceptDownloads: true, permissions: ['clipboard-read', 'clipboard-write'] });
  await ctx.route('https://api.github.com/**', route);
  await ctx.route('https://avatars.githubusercontent.com/**', route);
  const page = await ctx.newPage();
  const problems = [];
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') problems.push(m.text()); });
  page.on('pageerror', (e) => problems.push(String(e)));
  const shots = path.join(__dirname, '..', 'shots');

  console.log('Browser');
  await page.goto('file://' + path.join(__dirname, '..', 'docs', 'sign.html'));
  await page.fill('#logins', 'alice\n@Bob\ncarol\ndave\nghost');
  await page.click('#fetchBtn');
  await page.waitForFunction(() => document.getElementById('ringSummary').textContent.startsWith('Ring'));
  const summary = await page.textContent('#ringSummary');
  summary.startsWith('Ring: 3 users, 4 keys.') ? ok('fetch: Ring: 3 users, 4 keys.') : fail('summary: ' + summary);
  const signWarn = await page.textContent('#ringSummary .note.warn');
  const warnHref = await page.getAttribute('#ringSummary .note.warn a', 'href');
  signWarn === '3 of 4 keys are types flagged by the December 2026 NSA advisory. See the FAQ.' && warnHref === 'faq.html#nsa-advisory' ? ok('flagged-key warning on the sign page') : fail('sign warning: ' + signWarn + ' ' + warnHref);
  const status = await page.textContent('#ringStatus');
  /ghost/.test(status) ? ok('missing user reported') : fail('ghost not reported: ' + status);
  (await page.textContent('#ringList')).includes('skipped, no usable key') ? ok('hardware-key user skipped') : fail('dave not skipped');
  (await page.textContent('.stage')) === 'alpha' ? ok('alpha label shown') : fail('no Alpha label');
  (await page.textContent('#ringList')).includes('settings/ssh/new') ? ok('add-a-key help on skipped user') : fail('no add-key help');
  const how = await page.textContent('#copyHow');
  /cat ~\/.ssh\/id_ed25519/.test(how) ? ok('copy command for this system: ' + how) : fail('copyHow: ' + how);
  requests === 15 ? ok('15 API requests for 5 users') : fail('requests: ' + requests);

  await page.fill('#msg', 'The meeting moved to Thursday.\nBring the draft.');
  await page.fill('#key', alice.priv);
  await page.waitForSelector('#passRow:not([hidden])');
  ok('passphrase field shown for encrypted key');
  await page.fill('#pass', 'wrong one');
  await page.waitForFunction(() => /Wrong passphrase/.test(document.getElementById('keyStatus').textContent));
  ok('wrong passphrase reported');
  await page.fill('#pass', 'zebra crossing');
  await page.waitForFunction(() => document.getElementById('keyStatus').classList.contains('ok'));
  ok('key matched: ' + await page.textContent('#keyStatus'));
  await page.click('#signBtn');
  await page.waitForSelector('.sigtext');
  const sig = await page.textContent('.sigtext');
  sig.startsWith('-----BEGIN ZEBRASIGN SIGNATURE-----') ? ok('signature produced, ' + sig.length + ' chars') : fail('no signature');
  await page.click('.outfoot button');
  const clip = await page.evaluate(() => navigator.clipboard.readText());
  clip === sig ? ok('copy button copies the block') : fail('clipboard mismatch');
  await page.screenshot({ path: shots + '/sign.png', fullPage: true });

  // Key not in ring.
  await page.fill('#key', makeKey('ed25519').priv);
  await page.waitForFunction(() => /isn't in the ring.*settings\/ssh\/new/.test(document.getElementById('keyStatus').textContent));
  (await page.isDisabled('#signBtn')) ? ok('outside key refused, sign disabled') : fail('sign enabled for outside key');
  await page.fill('#key', carol.pub);
  await page.waitForFunction(() => /public key/.test(document.getElementById('keyStatus').textContent));
  ok('public key pasted: plain message');
  await page.fill('#logins', 'alice\nbob');
  (await page.textContent('#ringSummary')).includes('changed') ? ok('editing the list marks the ring stale') : fail('stale not shown');

  await page.fill('#logins', 'alice');
  await page.click('#fetchBtn');
  await page.waitForFunction(() => /^Ring/.test(document.getElementById('ringSummary').textContent));
  (await page.textContent('#ringSummary')).includes('With one user, the signature shows who signed it') ? ok('one-user ring warning') : fail('no one-user warning');

  // Verify. The paste box stays put; the result appears below it.
  await page.goto('file://' + path.join(__dirname, '..', 'docs', 'verify.html'));
  const check = async (text) => {
    await page.fill('#sig', text);
    await page.click('#verifyBtn');
  };
  const settled = () => page.waitForFunction(() => { const v = document.querySelector('.verdict'); return v && !v.classList.contains('v-pending'); });
  await check('From the group chat:\n\n' + sig + '\n');
  await settled();
  const vt = await page.textContent('.verdict');
  vt.includes('Valid.') && vt.includes('Exactly one of the above users is the true signer') ? ok('verdict: ' + vt) : fail('verdict: ' + vt);
  (await page.textContent('.hdr')).includes('one of') ? ok('From row lists the ring') : fail('From row');
  /flagged by the December 2026 NSA advisory/.test(await page.textContent('.hdr .note.warn')) ? ok('flagged-key warning on the verify page') : fail('no verify warning');
  (await page.textContent('.msgsheet')) === 'The meeting moved to Thursday.\nBring the draft.' ? ok('message shown exactly') : fail('message');
  (await page.isVisible('#sig')) ? ok('paste box stays visible after a valid result') : fail('paste box hidden');
  {
    // The timestamping download is the same file whatever the formatting of the pasted copy.
    const want = await Z.standardCopy(sig);
    await check(sig.split('\n').join(' '));
    await settled();
    const [dl] = await Promise.all([page.waitForEvent('download'), page.click('#stdcopy')]);
    const got = fs.readFileSync(await dl.path(), 'utf8');
    got === want.text && dl.suggestedFilename() === 'zebrasign-' + want.id + '.txt' ? ok('download for timestamping: ' + dl.suggestedFilename()) : fail('standard copy download: ' + dl.suggestedFilename());
  }
  (await page.textContent('#result')).includes('All 4 are still listed there') ? ok('keys line: all still listed') : fail('keys line');
  await page.screenshot({ path: shots + '/verify.png', fullPage: true });

  // Bob rotates his key; carol renames.
  const bobOld = USERS.bob.auth; USERS.bob.auth = [makeKey('p256').pub];
  USERS.caroline = USERS.carol; delete USERS.carol;
  await check(sig);
  await settled();
  const rt = await page.textContent('#result');
  rt.includes('1 of 4 is no longer listed there') && rt.includes('caroline') && rt.includes('signed as carol') ? ok('rotated key and rename shown') : fail('rotation: ' + rt);
  const rv = await page.textContent('.verdict');
  rv.includes('Not confirmed') && !rv.includes('Exactly one') ? ok('missing key: proof says not confirmed') : fail('rotation verdict: ' + rv);
  await page.screenshot({ path: shots + '/verify-rotated.png', fullPage: true });
  USERS.bob.auth = bobOld; USERS.carol = USERS.caroline; delete USERS.caroline;

  // One-user ring: says who signed.
  {
    const ak = (await Z.prepareKey(alice.pub)).key;
    const sb = await Z.signRing('Just me.', '2026-11-27', [{ login: 'alice', userId: 583231, key: ak }], await Z.parsePrivateKey(alice.priv, 'zebra crossing'));
    await check(Z.armor(sb));
    await settled();
    const sv = await page.textContent('.verdict');
    sv.includes('alice signed the message.') && sv.includes("isn't hidden") ? ok('one-user verdict names the signer') : fail('one-user verdict: ' + sv);
  }

  // A real signature under a false name: alice's account and key, labeled torvalds.
  {
    const ak = (await Z.prepareKey(alice.pub)).key;
    const sb = await Z.signRing('Linus here.', '2026-11-27', [{ login: 'torvalds', userId: 583231, key: ak }], await Z.parsePrivateKey(alice.priv, 'zebra crossing'));
    await check(Z.armor(sb));
    await settled();
    const sv = await page.textContent('.verdict');
    const hrefs = await page.$$eval('#result a', (as) => as.map((a) => a.getAttribute('href')));
    const from = await page.textContent('.hdr');
    sv.includes('alice signed the message.') && !sv.includes('torvalds') ? ok('claimed login: verdict names the real account') : fail('claimed login verdict: ' + sv);
    !hrefs.some((h) => /torvalds/.test(h || '')) && from.includes('signed as torvalds') ? ok('claimed login: no link to it, shown as "signed as"') : fail('claimed login links: ' + hrefs + ' / ' + from);
  }

  // Forged ring: valid proof over keys that aren't on these accounts.
  {
    const fk1 = makeKey('ed25519'), fk2 = makeKey('ed25519');
    const e1 = (await Z.prepareKey(fk1.pub)).key, e2 = (await Z.prepareKey(fk2.pub)).key;
    const fb = await Z.signRing('I am alice.', '2026-11-27', [{ login: 'alice', userId: 583231, key: e1 }, { login: 'bob', userId: 1024025, key: e2 }], await Z.parsePrivateKey(fk1.priv));
    await check(Z.armor(fb));
    await settled();
    const fv = await page.textContent('.verdict');
    fv.includes('Not confirmed') && !fv.includes('Exactly one') ? ok('forged ring with outside keys: not confirmed') : fail('forged ring verdict: ' + fv);
  }

  // Tampered.
  const body = Z.dearmor(sig);
  body.msg = 'The meeting moved to Friday.\nBring the draft.';
  await check(Z.armor(body));
  await page.waitForSelector('.v-invalid');
  ok('changed message: ' + await page.textContent('.verdict'));
  (await page.isVisible('#sig')) ? ok('paste box stays visible after an invalid result') : fail('paste box hidden on invalid');
  await check(sig.slice(0, 200));
  await page.waitForSelector('.v-invalid');
  (await page.textContent('.verdict')).includes('cut off') ? ok('truncated: cut-off message') : fail('truncated message');

  // GitHub down during the key check.
  await ctx.unroute('https://api.github.com/**');
  await ctx.route('https://api.github.com/**', (r) => r.abort());
  await check(sig);
  await settled();
  const off = await page.textContent('.verdict');
  off.includes('Not confirmed') && off.includes("GitHub couldn't be reached") ? ok('offline: proof checks out, says not confirmed') : fail('offline: ' + off);
  const offLinks = await page.$$eval('.hdr .who a', (as) => as.length);
  offLinks === 0 && (await page.textContent('#result')).includes('anyone making a signature can write any name') ? ok('offline: names unconfirmed, not linked') : fail('offline names: ' + offLinks);

  await page.emulateMedia({ colorScheme: 'dark' });
  await page.goto('file://' + path.join(__dirname, '..', 'docs', 'verify.html'));
  await ctx.unroute('https://api.github.com/**');
  await ctx.route('https://api.github.com/**', route);
  await check(sig);
  await settled();
  await page.screenshot({ path: shots + '/verify-dark.png', fullPage: true });

  // FAQ page: loads on its own, linked from the other pages.
  await page.goto('file://' + path.join(__dirname, '..', 'docs', 'faq.html'));
  const n = await page.locator('.faq h2').count();
  n === 8 ? ok('FAQ lists ' + n + ' questions') : fail('FAQ questions: ' + n);
  (await page.locator('#nsa-advisory').count()) === 1 ? ok('FAQ has the advisory anchor') : fail('no #nsa-advisory');
  await page.click('.themetoggle');
  (await page.getAttribute('html', 'data-theme')) === 'light' ? ok('theme toggle works on the FAQ page') : fail('theme toggle');
  await page.click('text=About');
  (await page.locator('.prose p').count()) === 3 ? ok('about page: three paragraphs') : fail('about page');
  await page.click('text=Verify');
  (await page.title()).includes('Verify') ? ok('navigation from the about page') : fail('nav');

  const real = problems.filter((p) => !/net::ERR_FAILED|Failed to load resource/.test(p));
  real.length ? fail('console: ' + real.join(' | ')) : ok('no console errors or CSP violations');
  await browser.close();
})();
