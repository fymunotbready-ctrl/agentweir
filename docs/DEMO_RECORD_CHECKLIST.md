# Record a clean 90-second demo — checklist

For one person at a Mac. No technical knowledge needed. Do the steps in order.
Tick each box only when you see the result written here.

The goal: a short video that ends on **`OK: chain valid`**. Nothing else.

---

## Before you record

- [ ] You have the `agentweir` folder on the Mac, with the file `agentweir` inside it.
      This is the same folder you used for the first video.
- [ ] You know how to open Terminal: press `Command` and `Space` together, type
      `Terminal`, press `Return`.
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

## Step 3 — practise once, with no recording

There are six commands. Paste one line, press `Return`, wait for it to finish,
then paste the next line. Do this until all six are done and the screen shows
`OK: chain valid`.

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
      `chain valid`. **This is the line the video must end on.**
- [ ] A line that starts with `note:` comes after it. It says there is no
      checkpoint next to the log. It is normal. It is not an error.

If any line fails, stop. Do not record. Take a photo of the screen and send it.

---

## Step 4 — reset, then record

1. Paste this, press `Return`: `clear`
2. Paste this, press `Return`: `rm -f policy.conf audit.jsonl audit.jsonl.lock audit.jsonl.checkpoint report.html; clear`
3. Press `Shift`+`Command`+`5` together. A small bar appears.
   - Choose **Record Entire Screen**.
   - Click **Record**. The recording starts at once.
4. Run the six commands from Step 3 again, in the same order, one at a time.
   Wait for each command to finish before the next one. Do not type.
5. When you see `OK: ... chain valid`, wait 2 seconds.
6. Click the stop button in the top bar (a square inside a circle).
7. The video is on the Desktop. Open it and check it plays.

Say one short sentence out loud at the start, for example:
"This tool records what an AI coding agent asked for, and blocks what the policy
does not allow. Watch two requests get blocked, then the log gets checked."

Then stay quiet. No music.

---

## Step 5 — upload to YouTube

1. Open the YouTube app. Tap your photo, top right.
2. Tap **Your channel**, then tap the camera button, then **Upload a video**.
3. Choose the video from your phone or your Mac.
4. Tap **Next** two times.
5. On the details screen, do Step 6 now, before you publish.
6. Tap **Visibility**, choose **Unlisted**, then **Save**.

**Unlisted** means only people with the link can watch. It still plays on the
website. Use **Public** only after the video is clean.

---

## Step 6 — fix the title, the description and the thumbnail

The easy way is the **YouTube Studio** app on the phone. Install it from the App
Store if it is not there. Sign in with the same account.

1. Open **YouTube Studio**. Tap **Content** (or **Videos**).
2. Tap the video.
3. Tap **Title**. Delete the old text. Type this, exactly:

   ```
   AgentWeir demo: block a request, verify the log
   ```

4. Tap **Description**. Paste this, exactly:

   ```
   A local default-deny network and MCP layer with a tamper-evident audit log for AI coding agents.

   This demo: two requests are blocked (a normal site, and the cloud metadata address), then the log is checked and prints "chain valid".

   Not a sandbox by default. HTTPS content is not inspected. Not independently reviewed. Do not rely on it to protect anything valuable yet.

   https://fymunotbready-ctrl.github.io/agentweir/
   ```

5. Thumbnail: open this link on the phone and save the picture to your photos:

   ```
   https://fymunotbready-ctrl.github.io/agentweir/thumbnail-1280x720.png
   ```

   Tap and hold the picture, then tap **Save image** (iPhone) or **Download
   image** (Android). It is 1280×720.
   - In YouTube Studio, tap the thumbnail, then **Upload thumbnail** (or
     **Change**).
   - Choose that photo. Tap **Save**.
   - YouTube asks you to verify your phone number before you can upload your own
     thumbnail. If it asks, do it once. It is free.
6. Tap **Save**, top right.

**Never write "world's first", "secure", "safe", "compliant" or "certified".**
Those words are not true, and a buyer will test them.

---

## Step 7 — send the link

- [ ] Open the video, tap **Share**, tap **Copy link**.
- [ ] Send the link. I will put it on the website and check the frames.

---

## If something goes wrong

- A red or "command not found" line means a line was pasted wrong. Do not try to
  repair it. Run `clear` and start Step 3 again. A re-record costs nothing.
- If the last command says `FAILED: checkpoint: the checkpoint is signed; pass
  --key FILE to verify it`, you did not run the clean-up line in Step 2, or an
  older file came back. Paste this and press `Return`, then run the last command
  again:
  ```
  rm -f audit.jsonl.checkpoint
  ```
- Do not run `agentweir checkpoint` in this demo. You do not need it here.
- The last command must be `verify`. Do not type anything after it. Stop the
  recording there.
- If the video is longer than 2 minutes, cut the quiet part at the start in the
  YouTube app: **Studio** → the video → **Editor** → **Trim**.

---

## Files

- Script with the reason for each step: `docs/DEMO_SCRIPT.md`
- Thumbnail, 1280×720: `docs/thumbnail-1280x720.png`, also published at
  <https://fymunotbready-ctrl.github.io/agentweir/thumbnail-1280x720.png> so the
  phone can open it. Same file, no edit.
