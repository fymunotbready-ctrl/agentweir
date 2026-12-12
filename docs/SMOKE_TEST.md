# Smoke test: six commands, one clean run

For one person at a Mac or a Linux machine. No technical knowledge needed. Do
the steps in order. Tick each box only when you see the result written here.

The goal: the last command prints **`OK: chain valid`**. Nothing else.

There is no video. The website shows a terminal replay instead.

---

## Before you start

- [ ] You have the `agentweir` folder, with the file `agentweir` inside it.
- [ ] You know how to open Terminal: press `Command` and `Space` together, type
      `Terminal`, press `Return`. On Linux, open your terminal app.
- [ ] You know how to copy and paste: `Command`+`C` and `Command`+`V`.

---

## Step 1 — open Terminal in the folder

Copy this line, paste it in Terminal, press `Return`:

```
cd ~/agentweir-v0.4.0-macos-arm64
```

- [ ] If you see `No such file or directory`, the folder has another name. Type
      `ls ~` and press `Return` to see the names, then `cd ~/<the name>`.
- [ ] If you see a line that ends with `%`, you are in the folder. Good.

---

## Step 2 — start clean

Copy these two lines, paste them, press `Return` once:

```
rm -f policy.conf audit.jsonl audit.jsonl.lock audit.jsonl.checkpoint report.html
clear
```

- [ ] The screen is now empty. This removes files from the last try, so nothing
      is reused.
- [ ] If an earlier try left `audit.jsonl.checkpoint`, the line above removes it.
      That file makes the last check fail with `FAILED: checkpoint: the checkpoint
      is signed; pass --key FILE to verify it`. It must not be there.

---

## Step 3 — run the six commands

Paste one line, press `Return`, wait for it to finish, then paste the next line.
Do this until all six are done and the screen shows `OK: chain valid`.

```
./agentweir selftest
```
- [ ] You see lines that start with `PASS`. It is 7 lines. The last one is
      `PASS ed25519 rfc8032 vector 3`.

```
./agentweir init --preset claude-code policy.conf
```
- [ ] You see `wrote policy.conf (preset claude-code)` and
      `REVIEW THIS FILE: host list is a starting point, not a guarantee.`

```
./agentweir run --policy policy.conf --log audit.jsonl -- sh -c 'curl -sS -m 3 -o /dev/null https://example.com; curl -sS -m 2 http://169.254.169.254/'
```
- [ ] You first see three normal lines: `mode=enforce log=audit.jsonl`, a
      `proxy http://127.0.0.1:<five digits>` line, and a `NOTE` line.
- [ ] You see `BLOCKED example.com:443 - host not in allowlist`.
- [ ] You see `curl: (56) CONNECT tunnel failed, response 403`. This is correct.
      The request was stopped.
- [ ] You see `BLOCKED 169.254.169.254:80 - host not in allowlist`.
- [ ] The last line is `agentweir: blocked by policy: host not in allowlist`.
      That is correct too.

  The five digits in the proxy line are a different port each time you run it.
  That is normal.

```
./agentweir report audit.jsonl
```
- [ ] You see two rows, `169.254.169.254:80` and `example.com:443`, each with
      `1` in the `BLOCKED` column.

```
./agentweir evidence audit.jsonl --out report.html
```
- [ ] You see `wrote report.html`.

```
./agentweir verify audit.jsonl
```
- [ ] You see a line that starts with `OK: 6 records` and contains
      `chain valid`.
- [ ] A line that starts with `note:` comes after it. It says there is no
      checkpoint next to the log. It is normal. It is not an error.

If any line fails, stop. Take a photo of the screen and send it.

---

## If something goes wrong

- A red or "command not found" line means a line was pasted wrong. Do not try to
  repair it. Run `clear` and start Step 3 again.
- If the last command says `FAILED: checkpoint: the checkpoint is signed; pass
  --key FILE to verify it`, you did not run the clean-up line in Step 2, or an
  older file came back. Paste this and press `Return`, then run the last command
  again:
  ```
  rm -f audit.jsonl.checkpoint
  ```
- Do not run `agentweir checkpoint` in this test. You do not need it here.
- The last command must be `verify`. Do not type anything after it.

---

## Files

- Script with the reason for each step: `docs/DEMO_SCRIPT.md`
