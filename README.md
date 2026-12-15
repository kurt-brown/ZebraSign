# ZebraSign

Unilaterally sign a message as "one of these GitHub users", using GitHub SSH keys. It runs in the browser: https://kurt-brown.github.io/ZebraSign/

This is a test version. It replaces the original ZebraSign desktop app
([kurt-brown/zebra](https://github.com/kurt-brown/zebra)), which used its
own keys and is no longer maintained. The two formats aren't compatible.

[git-ring](https://github.com/rot256/git-ring) by Mathias Hall-Andersen
came first with the same idea. It's a command-line tool for ring signatures over
GitHub and GitLab SSH keys. ZebraSign differs mainly in running in the
browser and carrying the ring inside the signature, so anyone can check it
later without knowing the ring in advance.

- `src/` is the shared core and `pages/` the page templates and copy. Edit
  those. Changes reach main through pull requests. `.github/workflows/check.yml`
  runs the tests on each pull request; once it's merged,
  `.github/workflows/pages.yml` runs them again, builds the pages and
  publishes them. Each built page is one self-contained HTML file.
- `node build.js` builds them locally into `docs/` (not committed).
- `tools/stripes.py` generates the zebra-stripe images in `pages/` (needs numpy
  and Pillow). The build embeds them in the pages.
- `PROTOCOL.md` describes the construction.
- Releases: run the Release workflow from the Actions tab with a version
  number. It tests, builds, and publishes the pages with their SHA-256
  hashes. Builds are reproducible: `node build.js` on the same commit gives
  the same pages.

## Tests

```
npm install         # test-only modules
npm test            # Node: key parsing, sign/verify round trips, tampering, GitHub client
npm run e2e         # browser via Playwright, with a fake GitHub API
```

Test keys are made with Node's crypto and converted by `sshpk`; encrypted
keys use the `bcrypt-pbkdf` npm module. These are test-only and not in the
pages.

## Traffic visibility

Everything runs in the page. Nothing is saved, and the private key and the
message are never sent anywhere.

- The sign page asks GitHub's API for the public keys of the users in the
  ring, and loads their avatars.
- The verify page checks the proof against the public keys inside the
  signature, which needs no network. It then asks GitHub's API whether each
  key is still listed on its account, and loads avatars.

The pages' Content-Security-Policy allows no other connections.
