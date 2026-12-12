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

## Before you publish

Read `PLACEHOLDERS.md`. It lists every value to fill and every claim to check.

Publishing to the GitHub Pages root would replace the current `index.html`,
`pricing.html` and `trust.html`. That is a separate, deliberate step.
