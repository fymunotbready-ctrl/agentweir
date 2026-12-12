# Fill these before publishing

## Placeholders in the pages

| Placeholder | Where | State |
| --- | --- | --- |
| `[EMAIL]` | footer on every page, `pilot.html`, `privacy.html` | Filled with `rickbusiness52@gmail.com`. |
| `[SECURITY EMAIL]` | `security.html` | Filled with `rickbusiness52@gmail.com`. A separate alias is still better. |
| `[FORM ENDPOINT]` | `pilot.html`, form `action` | **Done.** The form posts JSON to Web3Forms (`https://api.web3forms.com/submit`) with the access key in a hidden field, and Web3Forms sends the mail to `rickbusiness52@gmail.com`. The free plan covers 250 requests a month. If the key is empty, the page shows a preview note and sends nothing. |
| `[MAIN STARTUP URL]` | footer, one link | Removed, because there is no other product to link to. |

## Claims to check before you publish

1. **Platforms** — v0.4.0 publishes tarballs for `macos-arm64`, `macos-x86_64`, `linux-x86_64` and `linux-arm64`. There is **no native Windows build**; the download card says to use WSL2, and `install.sh` refuses a native Windows shell. Do not change that wording until a Windows build exists.
2. **Release asset names** — the download cards link the four tarballs and `SHA256SUMS` under the tag `v0.4.0`. When you cut v0.5.0, update those links and this file.
3. **"Self-tests for sha256 and ed25519"** — the binary runs them when you call `agentweir selftest`; it does not run them at startup. The page now says "built-in", not "at startup". Keep it that way unless the code changes.
4. **`--confine` on Linux and macOS** — it exists; do not claim Windows support. WSL2 is untested.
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
