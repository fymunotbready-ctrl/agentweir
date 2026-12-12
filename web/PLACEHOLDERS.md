# Fill these before publishing

## Placeholders in the pages

| Placeholder | Where | What to put |
| --- | --- | --- |
| `[EMAIL]` | footer on every page, `pilot.html`, `privacy.html` | The address you answer from. `fymunotbready@gmail.com` works today. |
| `[SECURITY EMAIL]` | `security.html` | The address for vulnerability reports. A separate alias is better than the public one. |
| `[FORM ENDPOINT]` | `pilot.html`, form `action` | A form service URL that accepts `POST` JSON and needs no account to read. Until it is set, the page shows a preview note and sends nothing. |
| `[MAIN STARTUP URL]` | footer, one link | Your other product, or delete the "Also from us" line. |

## Claims to check before you publish

1. **"macOS arm64 build available"** — true for v0.4.0. If you add Intel or Linux downloads, change the hero pill and the download button.
2. **Release asset names** — the install section names `agentweir-v0.4.0-macos-arm64.tar.gz` and `SHA256SUMS`. Check both on the release page. The one-liner uses `install.sh`, which checks the checksum.
3. **"Self-tests for sha256 and ed25519"** — the binary runs them when you call `agentweir selftest`; it does not run them at startup. The page now says "built-in", not "at startup". Keep it that way unless the code changes.
4. **`--confine` on Linux and macOS** — it exists; do not claim Windows support. Windows builds are not tested.
5. **"6 records"** — the demo log has six records only because of the two commands in the demo. Do not present it as a count you can promise.
6. **Pricing** — "Free" is true for the binary under the project licence. "Request access" for the pilot carries no price on purpose. Add a number only when you can invoice for it.
7. **No customers, no logos, no certification** — the pages say this plainly. Do not add a logo row or a testimonial until a real one exists in writing.
8. **Legal pages** — `privacy.html` and `terms.html` are stubs. They need an entity name, an address, a governing law and a read by a lawyer before you take money.
9. **Pilot response time** — the form promises a reply in two working days. Keep that, or change the text.
10. **Accessibility** — the pages have visible focus rings, labels on every field, and `prefers-reduced-motion` support. If you change the palette, check contrast again.

## What the demo does not show

The terminal on the home page replays the recorded output. It is a script in
`assets/site.js`, not a live shell, and it does not connect to a running
binary. The copy says "the same check the CLI runs" about the chain demo; keep
that wording so nobody reads it as a live proof.
