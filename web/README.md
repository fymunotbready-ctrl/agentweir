# agentweir marketing site

Static HTML, CSS and JavaScript. No build step, no dependencies.

## Run it

```
cd web
python3 -m http.server 3000
```

Open <http://localhost:3000>.

## Files

| File | Page |
| --- | --- |
| `index.html` | Home: hero, terminal, hash-chain demo, evidence, limits, install, pricing |
| `pilot.html` | Request a team pilot form |
| `docs.html` | Docs stub, with the six commands |
| `security.html` | What the log records, what it never collects, how to report a bug |
| `blog/what-your-coding-agent-tried-to-reach.html` | One post |
| `privacy.html`, `terms.html` | Stubs, need a legal read |
| `assets/site.css`, `assets/site.js` | Shared style and behaviour |
| `assets/og.png` | 1200×630 Open Graph image, made from the real hero |
| `screenshots/` | 1440px and 390px views |

## Publishing

The site is live at the GitHub Pages root. The repo root holds a copy of these
pages (`index.html`, `pilot.html`, `docs.html`, `security.html`,
`privacy.html`, `terms.html`, `blog/`, `assets/`). The older `pricing.html` and
`trust.html` stay at the root and still load on their own URLs.

After you edit anything here, copy it to the root and commit:

```
cp web/index.html web/pilot.html web/docs.html web/security.html \
   web/privacy.html web/terms.html ./
cp -r web/assets web/blog ./
```

Read `PLACEHOLDERS.md` for the values still to fill and the claims to check.
