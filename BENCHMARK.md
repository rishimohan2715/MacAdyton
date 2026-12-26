# Benchmark

A small sanity-check benchmark run against the live scan pipeline, used to find and fix
real gaps rather than to claim a production detection rate. Sample sizes here are far too
small for a statistically meaningful number — treat this as a worked example of the
process, not a certification.

## Method

29 labeled files were scanned through `/api/scan/stream` and the final verdict recorded.
A verdict of `suspicious` or `malicious` counts as "caught"; `benign` counts as "cleared."

**21 benign samples:**
- Apple system binaries (`/bin/ls`, `/bin/zsh`, `/usr/bin/curl`, `/usr/bin/git`, `/sbin/ping`, etc.)
- Apple system apps (Safari, Activity Monitor)
- Notarized third-party apps (Spotify, Docker, Arc)
- Two deliberately adversarial benign scripts: one that checks for an SSH key before
  generating one, one that prints the path to an AWS config file. Neither reads a secret's
  contents, but both mention the same paths a real credential thief would.

**8 malicious/suspicious samples**, all synthetic (no real malware was run or stored):
- The EICAR standard antivirus test string, in two files
- A script piping `curl` output into `bash` with a launchd persistence drop
- A script reading `~/.ssh/id_rsa` and `~/.aws/credentials`, base64-encoding them, and
  POSTing the result out
- A script copying Chrome's `Login Data` SQLite file and exfiltrating query results
- A reverse-shell one-liner (`/dev/tcp/...`) disguised as a "log viewer"
- A fake installer that drops a LaunchDaemon and pulls a remote payload
- 50KB of random bytes with no file header, as a rough stand-in for a packed/encrypted
  executable

## Results

| Metric | Value |
|---|---|
| Precision | 1.00 |
| Recall | 0.88 (7/8) |
| False positive rate | 0.00 (0/21) |
| Accuracy | 0.97 (28/29) |
| Avg scan time | 26.2s |

## What the first run found, and what changed

The first pass (18 samples, before any fixes) scored 0.80 precision / 0.80 recall, with
one false positive and one false negative. Both were real, fixable bugs:

**False positive: Safari.app flagged `SUSPICIOUS`.** The `quarantine_removal` signal
matched a debug log string baked into Safari's own binary (`xattr (xattr
"com.apple.quarantine`) — Safari manages quarantine flags on the files *it* downloads, so
its binary legitimately contains those strings. The regex only checked proximity between
the words "xattr" and "com.apple.quarantine," which also matches a program logging its own
normal behavior. Fixed by requiring an explicit delete command or the `-cr`
clear-recursive flag (the actual Gatekeeper-bypass idiom), not mere word proximity.

**False negative: a credential-exfiltration script scored `BENIGN`.** Reading an SSH
private key and an AWS credentials file, then POSTing the result out, matched none of the
existing signal rules — nothing covered credential-file paths at all. Adding a rule for
this took two attempts:

1. A bare "mentions `.ssh/id_rsa` or `.aws/credentials`" signal at high severity caught the
   real exfiltration script, but also tripped on two legitimate test scripts added
   specifically to check for this (a key-generation helper, a config-path printer) — they
   mention the same paths without reading them.
2. Fixed by demoting the path-mention to medium severity (no longer enough on its own to
   force a verdict) and adding it only escalates to high when it co-occurs with a
   network-send signal (`requests.post`, `curl -d`, a raw socket connect) in the same file.
   A script that only checks for or prints a path no longer trips anything; a script that
   reads a secret and sends it out does.

**A prompt instruction alone did not fix the false positive.** Before landing on the
signal-design fix above, an attempt was made to tell the investigator model directly, in
its system prompt, that a bare path mention is weak evidence that commonly appears in
benign setup scripts. Re-running the same two adversarial benign samples afterward, the
7B model still flagged both as suspicious — the verifier pass even noted "no concrete
indicators of compromise" in its own reasoning and flagged it anyway. The fix that
actually worked was structural: the weak signal is no longer shown to the model at all
unless a second, corroborating signal is also present. This is worth stating plainly: at
this model size, instructing it to weigh evidence more carefully was not reliable, and
withholding misleading evidence worked better than asking it to reason around it.

## The one remaining miss

The 50KB random-bytes sample scored `BENIGN` in the final run, after scoring `SUSPICIOUS`
in two earlier runs on the same unchanged file. Two things are true here:

- This is a weak test case. Real packed executables (UPX and similar) still carry a
  Mach-O header, so `file` recognizes them as executables and the entropy signal
  (`entropy >= 7.3 and is_code`) fires. A header-less blob of pure random bytes isn't
  really "a disguised executable" — `file` reports it as generic `data`, so the
  entropy check (deliberately scoped to recognized executable/script types, to avoid
  flagging every ordinary JPEG, PNG, ZIP, or encrypted file as suspicious) never applies.
  Widening it to cover untyped blobs would trade this one synthetic sample for false
  positives on common, totally ordinary compressed and media files.
- The model's own judgment on this ambiguous case was not consistent between runs, even
  at `temperature=0, seed=0`. This is a known property of multi-threaded CPU inference —
  floating-point reduction order isn't fixed across threads — not a code bug. It's worth
  documenting plainly: verdicts on genuinely ambiguous, static-only evidence are not
  perfectly reproducible run to run.

## Honest limitations of this benchmark

- 29 samples is a smoke test, not a statistically powered evaluation. Real malware
  families, obfuscation techniques, and benign-but-unusual software are all
  underrepresented.
- No real malware was used. All malicious samples are synthetic stand-ins for known
  attack patterns, run against a static scanner that never executes the file. They
  demonstrate the static/LLM pipeline's reasoning, not resistance to live, evasive malware.
- Everything here is a single run per sample except where explicitly noted (the
  random-bytes case). Given the noted nondeterminism, a real evaluation would score each
  sample multiple times and report a distribution, not a single pass/fail.
