// Verifier page.

let verifySeq = 0;
const fmtDate = (d) => new Date(d + 'T00:00:00Z').toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' });

function checkAnother() {
  verifySeq++;
  $('sigPanel').hidden = false;
  $('result').replaceChildren();
  $('sig').value = '';
  $('sig').focus();
}

async function verify() {
  const seq = ++verifySeq;
  const out = $('result');
  out.replaceChildren();
  let res;
  try {
    res = await verifyRing(dearmor($('sig').value));
  } catch (e) {
    out.append(el('p', { class: 'verdict v-invalid' }, el('span', { class: 'vword' }, 'Not valid.'), ' ', errText(e)));
    return;
  }
  const { body, ring } = res;

  // Group keys by user, keeping ring order.
  const users = [];
  for (const e of ring) {
    let u = users.find((x) => x.id === e.userId);
    if (!u) users.push(u = { id: e.userId, login: e.login, keys: [], note: el('span', { class: 'idnote' }) });
    u.keys.push({ key: e.key, st: el('span', { class: 'st wait' }, 'checking') });
  }

  // The proof only shows that one of the keys in the signature signed. The
  // result says "these users" only after GitHub confirms the keys are theirs.
  const word = el('span', { class: 'vword' }, 'Checking.');
  const line = el('span', null, 'Checking the keys on GitHub...');
  const proof = el('dd', { class: 'verdict v-pending' }, word, ' ', line);
  const keysLine = el('span');
  const notes = el('div');
  const set = (cls, w, text) => { proof.className = 'verdict ' + cls; word.textContent = w; line.textContent = text; };
  const fetched = 'The signer fetched these keys from GitHub on ' + fmtDate(body.signed_at) + '.';
  keysLine.textContent = fetched;

  out.append(el('div', { class: 'res' },
    el('dl', { class: 'hdr' },
      el('dt', null, 'From'),
      el('dd', null, users.length > 1 ? el('span', { class: 'oneof' }, 'one of') : null,
        users.map((u) => el('span', { class: 'who' }, avatarImg(u.id), profileLink(u.login), u.note))),
      el('dt', null, 'Signature proof'), proof,
      el('dt', null, 'Keys'),
      el('dd', null, keysLine,
        el('details', { class: 'more' }, el('summary', null, 'Show keys'),
          el('div', { class: 'idlist' }, users.map((u) => el('div', { class: 'idrow' }, avatarImg(u.id),
            el('div', { class: 'idmeta' }, el('div', { class: 'idname' }, u.login),
              el('ul', { class: 'keys' }, u.keys.map((k) => el('li', null,
                el('span', { class: 'kt' }, keyLabel(k.key)), el('span', { class: 'fp' }, k.key.fp), k.st)))))))))),
    el('div', { class: 'msglabel' }, 'Message'),
    el('div', { class: 'msgsheet' }, body.msg),
    notes,
    el('div', { class: 'row mt2' }, el('button', { onclick: checkAnother }, 'Check another signature'))));
  $('sigPanel').hidden = true;

  // Compare with what GitHub lists now. Accounts are looked up by ID, since logins can change.
  let missing = 0, renamed = 0;
  try {
    for (const u of users) {
      const now = await fetchUserById(u.id);
      if (seq !== verifySeq) return;
      if (now.missing) {
        u.note.textContent = 'account deleted';
        for (const k of u.keys) { k.st.className = 'st warn'; k.st.textContent = 'no longer listed'; missing++; }
        continue;
      }
      if (now.login.toLowerCase() !== u.login.toLowerCase()) { renamed++; u.note.textContent = 'now ' + now.login; }
      for (const k of u.keys) {
        const listed = now.keyIds.has(k.key.id);
        k.st.className = 'st ' + (listed ? 'ok' : 'warn');
        k.st.textContent = listed ? 'still listed' : 'no longer listed';
        if (!listed) missing++;
      }
    }
  } catch (e) {
    if (seq !== verifySeq) return;
    for (const u of users) for (const k of u.keys) if (k.st.textContent === 'checking') { k.st.className = 'st wait'; k.st.textContent = 'not checked'; }
    set('v-warn', 'Not confirmed.', 'The proof checks out, but GitHub couldn\'t be reached to confirm these keys belong to these accounts.');
    keysLine.textContent = fetched + ' ' + errText(e);
    return;
  }
  const total = ring.length;
  if (!missing) {
    if (users.length === 1) set('v-valid', 'Valid.', users[0].login + ' signed the message. With one user in the ring, the signer isn\'t hidden.');
    else set('v-valid', 'Valid.', 'Exactly one of the above users is the true signer of the message. Which one it was cannot be determined by the signature.');
    keysLine.textContent = fetched + (total === 1 ? ' It\'s still listed there.' : ' All ' + total + ' are still listed there.');
  } else {
    set('v-warn', 'Not confirmed.', 'The proof checks out, but ' + missing + ' of ' + total + ' keys aren\'t on these GitHub accounts now. So it was signed with one of these keys, but maybe not by one of these users.');
    keysLine.textContent = fetched + ' ' + missing + ' of ' + total + (missing === 1 ? ' is' : ' are') + ' no longer listed there.';
    notes.append(el('p', { class: 'note' }, 'A key that\'s no longer listed may have been removed or replaced by its owner since then. Or the signer used keys that never belonged to that account. This page can\'t tell which.'));
  }
  if (renamed) notes.append(el('p', { class: 'note' }, 'Some accounts have changed their username since. They\'re matched by account ID, so this doesn\'t affect the result.'));
}

$('verifyBtn').addEventListener('click', verify);
$('sig').addEventListener('paste', () => setTimeout(verify, 0));
