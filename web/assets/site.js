/* agentweir site — vanilla JS, no dependencies. */
(function () {
  "use strict";

  var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* ---------- nav condense ---------- */
  var nav = document.querySelector(".nav");
  if (nav) {
    var onScroll = function () {
      nav.classList.toggle("is-condensed", window.scrollY > 24);
    };
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
  }

  /* ---------- mobile menu ---------- */
  var navLinks = document.querySelector(".nav-links");
  if (nav && navLinks) {
    var toggle = document.createElement("button");
    toggle.className = "nav-toggle";
    toggle.type = "button";
    toggle.setAttribute("aria-label", "Menu");
    toggle.setAttribute("aria-expanded", "false");
    toggle.setAttribute("aria-controls", "nav-sheet");
    toggle.innerHTML = "<span></span>";

    var sheet = document.createElement("div");
    sheet.className = "nav-sheet glass";
    sheet.id = "nav-sheet";
    [].slice.call(navLinks.querySelectorAll("a")).forEach(function (a) {
      var c = document.createElement("a");
      c.href = a.getAttribute("href");
      c.textContent = a.textContent;
      sheet.appendChild(c);
    });

    nav.insertBefore(toggle, nav.querySelector(".btn"));
    nav.parentNode.parentNode.insertBefore(sheet, nav.parentNode.nextSibling);

    var setOpen = function (open) {
      nav.classList.toggle("nav-open", open);
      sheet.classList.toggle("is-open", open);
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    };
    toggle.addEventListener("click", function () {
      setOpen(toggle.getAttribute("aria-expanded") !== "true");
    });
    sheet.addEventListener("click", function (e) {
      if (e.target.tagName === "A") setOpen(false);
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") setOpen(false);
    });
    window.addEventListener("resize", function () {
      if (window.innerWidth > 900) setOpen(false);
    });
  }

  /* ---------- reveal on scroll ---------- */
  var revealEls = [].slice.call(document.querySelectorAll(".reveal"));
  if (revealEls.length) {
    if (!("IntersectionObserver" in window) || reduced) {
      revealEls.forEach(function (el) { el.classList.add("in"); });
    } else {
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (e.isIntersecting) {
            e.target.classList.add("in");
            io.unobserve(e.target);
          }
        });
      }, { rootMargin: "0px 0px -8% 0px", threshold: 0.12 });
      revealEls.forEach(function (el) { io.observe(el); });
    }
  }

  /* ---------- copy buttons ---------- */
  [].slice.call(document.querySelectorAll("[data-copy]")).forEach(function (btn) {
    btn.addEventListener("click", function () {
      var sel = btn.getAttribute("data-copy");
      var src = sel === "self" ? btn.parentNode.querySelector("pre") : document.querySelector(sel);
      if (!src) return;
      var text = src.innerText.replace(/\u00a0/g, " ");
      var done = function () {
        var old = btn.textContent;
        btn.textContent = "Copied";
        btn.classList.add("done");
        window.setTimeout(function () {
          btn.textContent = old;
          btn.classList.remove("done");
        }, 1600);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () { fallback(text, done); });
      } else {
        fallback(text, done);
      }
    });
  });

  function fallback(text, done) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); done(); } catch (err) { /* ignore */ }
    document.body.removeChild(ta);
  }

  /* ---------- terminal ---------- */
  var term = document.getElementById("term-body");
  if (term) {
    var steps = [
      { type: "cmd", text: "./agentweir init --preset claude-code policy.conf" },
      { type: "out", text: "wrote policy.conf (preset claude-code)" },
      { type: "warn", text: "REVIEW THIS FILE: host list is a starting point, not a guarantee." },
      { type: "cmd", text: "./agentweir run --policy policy.conf --log audit.jsonl -- \\\n  sh -c 'curl -sS -m 3 https://example.com; curl -sS -m 2 http://169.254.169.254/'" },
      { type: "out", text: "agentweir: mode=enforce log=audit.jsonl" },
      { type: "out", text: "proxy http://127.0.0.1:53621" },
      { type: "note", text: "NOTE: programs that ignore the proxy settings are not restricted in this mode." },
      { type: "bad", text: "BLOCKED example.com:443 - host not in allowlist" },
      { type: "out", text: "curl: (56) CONNECT tunnel failed, response 403" },
      { type: "bad", text: "BLOCKED 169.254.169.254:80 - host not in allowlist" },
      { type: "out", text: "agentweir: blocked by policy: host not in allowlist" },
      { type: "cmd", text: "./agentweir report audit.jsonl" },
      { type: "out", text: "HOST:PORT                              ALLOWED  BLOCKED  WOULD-BLOCK  ERRORS" },
      { type: "out", text: "169.254.169.254:80                           0        1            0       0" },
      { type: "out", text: "example.com:443                              0        1            0       0" },
      { type: "out", text: "\nSummary: 6 records" },
      { type: "out", text: "  network blocked: 2" },
      { type: "cmd", text: "./agentweir evidence audit.jsonl --out report.html" },
      { type: "out", text: "wrote report.html" },
      { type: "cmd", text: "./agentweir checkpoint audit.jsonl --key key.txt" },
      { type: "out", text: "wrote audit.jsonl.checkpoint (signed with the key file)" },
      { type: "cmd", text: "./agentweir verify audit.jsonl --key key.txt" },
      { type: "ok", text: "OK: 6 records across 1 file(s), chain valid, checkpoint matches, last hash 9f2c…a71b" }
    ];

    var playToken = 0;
    var started = false;
    var caret = null;

    function clearTerm() {
      term.innerHTML = "";
      caret = document.createElement("span");
      caret.className = "caret";
      caret.setAttribute("aria-hidden", "true");
    }

    function appendLine(cls, text) {
      var div = document.createElement("div");
      div.className = "term-line " + cls;
      div.textContent = text;
      term.appendChild(div);
      term.scrollTop = term.scrollHeight;
      return div;
    }

    function typeCommand(cmd, line, token, after) {
      if (reduced) {
        line.textContent = "$ " + cmd;
        after();
        return;
      }
      var i = 0;
      var chunk = Math.max(2, Math.ceil(cmd.length / 70));
      (function tick() {
        if (token !== playToken) return;
        i = Math.min(cmd.length, i + chunk);
        line.textContent = "$ " + cmd.slice(0, i);
        term.scrollTop = term.scrollHeight;
        if (i < cmd.length) window.setTimeout(tick, 14);
        else after();
      })();
    }

    function play() {
      var token = ++playToken;
      started = true;
      clearTerm();
      var i = 0;

      function next() {
        if (token !== playToken) return;
        if (i >= steps.length) {
          if (caret && caret.parentNode) caret.parentNode.removeChild(caret);
          term.appendChild(caret ? caret : document.createElement("span"));
          return;
        }
        var s = steps[i++];
        if (s.type === "cmd") {
          var line = appendLine("t-line", "");
          var prompt = document.createElement("span");
          prompt.className = "t-prompt";
          prompt.textContent = "$ ";
          var cmdSpan = document.createElement("span");
          cmdSpan.className = "t-cmd";
          line.appendChild(prompt);
          line.appendChild(cmdSpan);
          line.classList.add("t-cmd-line");
          typeCommand(s.text, cmdSpan, token, function () {
            window.setTimeout(function () {
              line.textContent = "$ " + s.text;
              next();
            }, 160);
          });
        } else {
          var cls = s.type === "out" ? "t-out" : s.type === "cmd" ? "t-cmd" : "t-" + s.type;
          appendLine(cls, s.text);
          window.setTimeout(next, s.type === "ok" ? 60 : 120);
        }
      }
      next();
    }

    var replay = document.getElementById("term-replay");
    if (replay) replay.addEventListener("click", play);

    if (reduced) {
      clearTerm();
      steps.forEach(function (s) {
        if (s.type === "cmd") appendLine("t-cmd", "$ " + s.text);
        else appendLine(s.type === "out" ? "t-out" : "t-" + s.type, s.text);
      });
      if (caret) caret.remove();
    } else if ("IntersectionObserver" in window) {
      var tio = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (e.isIntersecting && !started) {
            play();
            tio.disconnect();
          }
        });
      }, { threshold: 0.25 });
      tio.observe(term);
    } else {
      play();
    }
  }

  /* ---------- hash chain demo ---------- */
  var rail = document.getElementById("chain-rail");
  if (rail) {
    var tamper = document.getElementById("tamper");
    var truncate = document.getElementById("truncate");
    var checkpoint = document.getElementById("checkpoint");
    var verdict = document.getElementById("chain-verdict");
    var HASHES = ["3c91d2", "7ab40e", "e1f5a9", "b62c07", "44d8f1", "9f2ca7"];
    var NAMES = ["init", "net.connect", "net.connect", "net.connect", "report", "checkpoint"];

    function build() {
      rail.innerHTML = "";
      HASHES.forEach(function (h, idx) {
        var b = document.createElement("div");
        b.className = "block";
        b.setAttribute("role", "listitem");
        b.innerHTML =
          '<span class="lbl">record</span>' +
          '<span class="n">#' + (idx + 1) + "</span>" +
          '<span class="lbl">' + NAMES[idx] + "</span>" +
          '<span class="lbl" style="margin-top:6px">hash</span>' +
          '<span class="h">' + h + "…</span>";
        rail.appendChild(b);
      });
    }

    function render() {
      var blocks = rail.children;
      var isTampered = tamper.checked;
      var isTruncated = truncate.checked;
      var hasCp = checkpoint.checked;

      for (var i = 0; i < blocks.length; i++) {
        blocks[i].classList.remove("broken", "gone");
      }

      if (isTampered) {
        blocks[2].classList.add("broken");
      }
      if (isTruncated) {
        blocks[4].classList.add("gone");
        blocks[5].classList.add("gone");
      }

      var html;
      if (isTampered) {
        html =
          '<span class="v-bad">FAILED: chain broken at record 3.</span>\n' +
          "record 3 does not match the hash record 2 committed to.\n" +
          '<span class="v-note">verify exits 1. The log was edited after it was written.</span>';
      } else if (isTruncated && hasCp) {
        html =
          '<span class="v-bad">FAILED: checkpoint: the log ends at record 4 but the checkpoint is at 6.</span>\n' +
          '<span class="v-note">verify exits 1. The signed checkpoint catches the cut-off.</span>';
      } else if (isTruncated) {
        html =
          '<span class="v-ok">OK: 4 records across 1 file(s), chain valid, last hash 44d8f1…</span>\n' +
          '<span class="v-note">note: there is no checkpoint next to this log, so cutting off the newest\n' +
          "records would not be detected (see `agentweir checkpoint`).</span>";
      } else if (hasCp) {
        html =
          '<span class="v-ok">OK: 6 records across 1 file(s), chain valid, checkpoint matches, last hash 9f2ca7…</span>\n' +
          '<span class="v-note">verify exits 0. The log and the signed checkpoint agree.</span>';
      } else {
        html =
          '<span class="v-ok">OK: 6 records across 1 file(s), chain valid, last hash 9f2ca7…</span>\n' +
          '<span class="v-note">note: there is no checkpoint next to this log, so cutting off the newest\n' +
          "records would not be detected (see `agentweir checkpoint`).</span>";
      }
      verdict.innerHTML = html;
    }

    build();
    render();
    [tamper, truncate, checkpoint].forEach(function (el) {
      el.addEventListener("change", render);
    });
  }

  /* ---------- pilot form ---------- */
  var form = document.getElementById("pilot-form");
  if (form) {
    var success = document.getElementById("pilot-success");
    var status = document.getElementById("form-status");
    var endpoint = form.getAttribute("action") || "";
    var keyInput = form.querySelector('[name="access_key"]');
    var unset = /FORM\s*ENDPOINT/i.test(endpoint) || !keyInput || !keyInput.value.trim();

    var rules = {
      name: function (v) { return v.trim().length >= 2; },
      email: function (v) { return /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(v.trim()); },
      company: function (v) { return v.trim().length >= 2; },
      role: function (v) { return v.trim().length >= 2; },
      agents: function (v) { return v.trim().length >= 1; },
      message: function () { return true; }
    };

    function fieldOf(input) { return input.closest(".field"); }

    function showError(input, ok) {
      var field = fieldOf(input);
      if (!field) return ok;
      var err = field.querySelector(".err");
      input.setAttribute("aria-invalid", ok ? "false" : "true");
      if (err) err.textContent = ok ? "" : "Please fill this in." + (input.name === "email" ? " Use a work email." : "");
      return ok;
    }

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      if (status) status.textContent = "";

      // Honeypot: a real person never fills this.
      var trap = form.querySelector('[name="website"]');
      if (trap && trap.value) return;

      var inputs = [].slice.call(form.querySelectorAll("input, textarea")).filter(function (el) {
        return el.type !== "hidden" && el.type !== "submit" && el.name && el.name !== "website";
      });

      var allOk = true;
      inputs.forEach(function (input) {
        var rule = rules[input.name];
        if (!rule) return;
        var ok = rule(input.value);
        if (!ok) allOk = false;
        showError(input, ok);
      });
      if (!allOk) {
        var firstBad = form.querySelector('[aria-invalid="true"]');
        if (firstBad) firstBad.focus();
        if (status) status.textContent = "Check the fields marked in red.";
        return;
      }

      if (unset) {
        // Preview build: no endpoint is configured, so nothing leaves the page.
        form.hidden = true;
        if (success) {
          success.hidden = false;
          var note = success.querySelector("[data-preview-note]");
          if (note) note.hidden = false;
          success.focus();
        }
        return;
      }

      var btn = form.querySelector('button[type="submit"]');
      if (btn) { btn.disabled = true; btn.textContent = "Sending…"; }

      fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(Object.fromEntries(new FormData(form).entries()))
      }).then(function (res) {
        return res.json().then(
          function (body) { return { ok: res.ok, body: body }; },
          function () { return { ok: res.ok, body: null }; }
        );
      }).then(function (r) {
        // The form service answers 200 even when it rejects the request.
        if (!r.ok || !r.body || r.body.success !== true) {
          throw new Error((r.body && r.body.message) || "the form service refused the request");
        }
        form.hidden = true;
        if (success) { success.hidden = false; success.focus(); }
      }).catch(function (err) {
        if (window.console && console.warn) console.warn("pilot form:", err && err.message);
        if (status) status.textContent = "The form could not send. Email rickbusiness52@gmail.com instead.";
        if (btn) { btn.disabled = false; btn.textContent = "Request a team pilot"; }
      });
    });

    [].slice.call(form.querySelectorAll("input, textarea")).forEach(function (input) {
      input.addEventListener("blur", function () {
        var rule = rules[input.name];
        if (rule && input.value.trim()) showError(input, rule(input.value));
      });
    });
  }
})();
