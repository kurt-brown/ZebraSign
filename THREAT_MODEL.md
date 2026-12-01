# ZebraSign threat model

What ZebraSign is meant to protect, against whom, and where it stops. For the
construction itself, see `PROTOCOL.md`.

## What a valid signature shows

1. **Someone holding one of the ring's private keys made it.** Nobody without
   one of those keys can produce a signature that verifies, for that message,
   date and list of users.
2. **Which key it was can't be told from the signature**, by anyone, ever.
   This holds even for someone who later learns every private key in the
   ring (see the last point in `PROTOCOL.md`).
3. **The keys belong to those GitHub accounts.** The verify page checks that
   GitHub lists each key on the account with that user ID now. If a key is no
   longer listed, the result is "Not confirmed", not "Valid".

## What it doesn't show

- **That the account's owner signed.** It shows someone with the key did. A
  stolen key, a key shared between people, or a key an attacker added to a
  hijacked GitHub account all sign the same way.
- **When it was signed.** The date is whatever the signer's page put in. A
  signer can backdate or postdate it. It's covered by the proof, so nobody
  else can change it afterwards.
- **That the ring members agreed to be in it.** The signer picks the ring.
  That's the point of a ring signature, and it means a ring says nothing
  about the other members.
- **Who sent it, or to whom.** A signature can be copied and reposted. It
  isn't tied to an audience or a channel.
- **That the signer included all of a member's keys.** The sign page
  includes every usable key a member has on GitHub, but a modified page could
  leave some out. That doesn't make the signature false.

## Who we defend against

### Readers of the signature

Anyone who sees the signature, including the people in the ring. They learn
the message, the date, the ring and the keys. They can't learn which ring
member signed. A ring member can't prove they didn't sign, and neither can
anyone else. That's deliberate: if innocent members could prove it, the
signer would be whoever couldn't.

### Someone investigating the signer

This is an employer, a government, or anyone else with resources who wants
to know who signed. The cryptography doesn't help them, but everything around
it can:

- **The message itself.** Who knew this, how it's phrased, and when it
  appeared usually narrow things down far more than any ring widens them.
  Documents may be watermarked or handed out in slightly different versions
  to catch exactly this. ZebraSign can't help with that.
- **GitHub's logs.** To sign, the page asks GitHub for every ring member's
  keys, from the signer's IP address, minutes before the signature exists.
  Someone who can get GitHub's logs could match the ring to that request.
  Tor Browser or a VPN hides the address. The sign page says so.
- **The signer's device.** Browser history, the clipboard (and any clipboard
  manager that keeps history), shell history from copying the key, and saved
  copies of the signature can all show who used ZebraSign. A private window
  and clearing the clipboard afterwards help.
- **The signer's network.** A work network or work device can be monitored
  directly. Signing from one is a bad idea whatever tool is used.
- **The size of the ring.** A ring of people who obviously couldn't know the
  information protects nobody. The signer has to pick a ring the reader will
  find plausible.

### The people serving the page

Whoever controls what code the page runs can do anything: read the private
key as it's pasted, send it somewhere, or hide the signer's identity in the
signature's random-looking numbers, where no verifier could see it. That
includes:

- the owner of the GitHub account the site is published from (or anyone who
  takes it over),
- GitHub, which hosts the site,
- anyone able to break or intercept HTTPS between the signer and GitHub.

The page's Content-Security-Policy only lets it contact api.github.com and
GitHub's avatar server, but a modified page can change that policy too.

The defense is not trusting the live site for anything that matters. Each
release is published as files with their SHA-256 hashes, and the build is
reproducible: anyone can build a release from the source and get the same
hashes. A signer can download a release once, check its hash, review it if
they like, and open that copy from their own computer every time. It still
needs to reach GitHub to fetch keys, but nothing else.

### Browser extensions

Extensions that can read pages can read a pasted private key. Use a private
window with extensions disabled, or Tor Browser.

### A dishonest signer

The signer controls the ring and the date. On top of what's listed under
"What it doesn't show":

- **Keys that aren't the account's.** A signer can put any key next to any
  username. The verify page catches it, because GitHub doesn't list that key
  on that account, and the result is "Not confirmed".
- **Keys removed later.** If a member removes a key after the signature is
  made, the page can't tell that apart from a key that was never there, so it
  also says "Not confirmed". That's a weakness for honest signers. A member
  can downgrade any signature that names them.
- **Keys whose private half is known.** If any ring key's private key is
  public (an example key from a tutorial, a known-weak key), anyone could
  have made the signature, and the ring proves nothing. The page doesn't
  check for these yet.

### Weak keys and cryptographic attacks

A ring is only as hard to forge as its weakest key. RSA-2048, about 112-bit
security, is the weakest accepted. Ed25519 and P-256 keys give about 128
bits. The modulus checks for RSA (`PROTOCOL.md`) stop keys anyone could
prove knowledge for, but can't prove a modulus is hard to factor.

Randomness comes from the browser's `crypto.getRandomValues`. The arithmetic
is JavaScript BigInt, which isn't constant-time. That would matter only to an
attacker who can time computations on the signer's own machine, and such an
attacker could probably read the key anyway.

### Availability

Signing needs GitHub's API (60 requests per hour per IP address without
signing in). Verifying the proof works offline, but confirming the keys
needs GitHub too. If GitHub is down, rate-limited or blocked, signatures can
still be checked but not confirmed.

## Out of scope

Malware on the signer's or verifier's computer, an attacker who can watch
the signer's screen, and how the signature is distributed after it's made.

## Advice that follows from this

For anything that matters:

- Use a downloaded release whose hash you've checked, not the live site.
- Use Tor Browser, or at least a VPN, and not a work device or network.
- Use a key added to GitHub as a signing key only, so a leak can't push code.
- Choose a ring the reader will believe could have written the message, and
  think about what the message itself gives away.
- Clear the clipboard afterwards.
