# Galaxy-Xcover-6-pro-root-android-16
Xcover 6 pro android 16 kernel 5.4.289 with LSPrivilege

# Temporary root on the Galaxy XCover6 Pro (SM-G736U), kernel 5.4.289 — step-by-step report

**Date:** 2026-12-28
**Device:** Samsung Galaxy XCover6 Pro, SM-G736U (US model)
**Kernel:** `5.4.289-qgki-32200428-abG736USQSEGZE1`
**Build:** `G736USQSEGZE1`
**Goal:** get a usable temporary root on the phone, make Shizuku+ run as root,
and put the whole process behind two buttons in an on-phone app.
**Result:** temporary uid 0 on the current boot, with a root command FIFO, a
`su` shim, and Shizuku+ running in root mode (`Service API 13.6 · root`).
Root ends at reboot. No partition was written; the bootloader stays locked.

This report is the story of how the exploit was made to work on this phone,
including what failed, what the logs showed, and how each failure was fixed.
The general procedure for other 5.4.289 kernels is in
`5.4.289-temp-root-guide.md`.

---

## 1. Target and starting point

| Item | Value |
|---|---|
| Device | Samsung Galaxy XCover6 Pro SM-G736U |
| Kernel | `5.4.289-qgki-32200428-abG736USQSEGZE1` |
| Bootloader | `G736USQSEGZE1`, locked, verified boot untouched |
| SELinux before exploit | Enforcing |
| Access | `adb shell`, uid 2000, `Seccomp: 0` |
| Exploit base | [LSPosed/LSPrivilege](https://github.com/LSPosed/LSPrivilege), CVE-2026-43499 backend (PI-futex race) |
| Firmware analysis | `boot.img` and the matching `kallsyms` for the build (61 MB `kernel.elf` with symbols; 191,742 symbols in the kallsyms list) |

At the start, the stock LSPrivilege app was installed on the phone but it could
not be rebuilt and installed over itself (signature mismatch with the installed
release build), so the work moved to a standalone build and a command-line
flow on the phone. Root came from the native binary run through `adb shell`
(uid 2000), not from the app's own process.

Every reboot gives a new KASLR slide, SELinux enforcing again, and no root.

---

## 2. How the exploit works

The full background is in the guide. In short, the CVE-2026-43499 PI-futex
race is turned into a kernel write primitive with a multicast waiter route and
a heap spray. The stages on this phone:

- **W1:** write 0 to `selinux_enforcing` → SELinux Permissive.
- **W1b:** repair the multicast route's scratch page before the next write.
- **W2:** write a fake credential into a parked child process. One route does
  two writes: `page->slab_cache = cred_jar_ro`, then `child_task->cred = V`.
  Then a second, separate 8-byte zero write clears the child's DEFEX fast-hash
  bucket.
- **W3:** clear seccomp. **Skipped** in this flow: `adb shell` already has
  `Seccomp: 0`.
- **Handoff:** the rooted child runs the LSPrivilege root script. Because this
  is a non-GKI 5.4 kernel, the script's KMI parse fails and a fork change
  starts a root command FIFO instead of loading a KernelSU module.

A route attempt succeeds about **1.5–2 %** of the time. That is the main
reason the process needs many tries and often survives several panics.

---

## 3. Timeline: how it was achieved

### Step 1 – Profile for the exact build

- Extracted a profile from the phone's exact `boot.img` with the LSPrivilege
  extractor; it produced a profile for `5.4.289-qgki-32200428-abG736USQSEGZE1`.
  The vulnerable `remove_waiter()` path was present (extractor did not reject
  the image).
- Kept a clean base profile and patched a copy for every boot:
  - `max_calls = 1`, `burst_calls = 1`
  - `w1_attempts = 90`, `w2_attempts = 90`
  - `kernel_phys_load = 0xa0080000 + slide`
  - consumer route CPUs: `main = 0`, `consumer = 1`
- Wrote a small patch script (`xcover-mkprofile.py`) that writes each u64
  little-endian value directly after its key string in the binary profile.

### Step 2 – Finding the KASLR slide on every boot

- On this phone the slide is visible through ftrace's `sched_blocked_reason`
  event. The scan:
  1. turns the event on, runs a short `find /`, turns it off;
  2. reads the text trace for `caller=symbol+0xoffset/` pairs;
  3. captures 4 s of `trace_pipe_raw` from each of the 8 CPUs and parses raw
     records (type 73, absolute caller at offset +20);
  4. loads the build's `kallsyms` (191,742 symbols) and votes:
     `slide = caller - symbol_link_address - offset`, page-aligned.
- A good scan looked like this (boot `553eb795`):
  `caller pointers found: 51`, `candidate slide=0xc0000 matches=50`
  (next candidate had 1 match), then `kernel_phys_load = 0xa0140000`.
- Slides are page-aligned, under `0x40000000`, and new every boot. Slides
  recorded during the work: `0xc0000`, `0xf0000`, `0xf8000`, `0x120000`,
  `0x128000`, `0x140000`, `0x148000`, `0x170000`, `0x188000`, `0x190000`,
  `0x198000`, `0x1b8000`, `0x1e8000`, `0x200000`, among others.
- The host script (`xcover_fix_slide.py`) and later the app port of the same
  logic both found the slide on the first try after a boot had settled.

### Step 3 – First working kernel writes

- Early builds reached W1 and then failed at W2.
- **v21 fix:** W2 used the wrong base for image symbols. The profile's
  runtime addresses are based at `kImageTextBase`; values taken straight from
  `kernel.elf` were off by `0x70000000` (`kImageLinkDelta`). With the fix a
  child showed `uid=0 euid=0 fsuid=0 egid=0` for the first time.

### Step 4 – DEFEX kills the rooted child

- Immediately after the first rooted child, the saved kernel log showed:

  ```
  [DEFEX] [1]: credential violation [task=..., uid=0, ...] stored [euid=2000 ...]
          current [uid=0 euid=0 fsuid=0 egid=0]
  ```

  The child was killed. About 12 ms later the kernel hit a second bug:

  ```
  BUG: Bad page state in process lsprivilege_xco ...
  ```

  and panicked.

- **Why DEFEX killed it (from kernel disassembly):**
  `task_defex_check_creds()` reads the stored creds through
  `get_task_creds()`, which for `tgid <= 0x8000` uses
  `creds_fast_hash[tgid]`. A NULL bucket reads as `uid=fsuid=egid=0,
  flags=1`. For a process leader (`tgid == pid`) the check takes the
  `ref_uid == 0` path, stores `(1,1,1,flags=1)` and allows the task. The
  child still had an old stored credential entry from its shell identity, so
  the stored vs current credentials did not match and PED fired.

- **Why the panic:** the cred route forges `page->slab_cache = cred_jar_ro`
  on the payload page. When that order-3 page was freed (socket pair closed
  or process exit), the page allocator dereferenced the forged pointer and
  hit the bad-page path.

### Step 5 – Fixes (v22–v25)

1. **Keep the hit page alive (v22).** After every cred route,
   `pin_current_page()` duplicates the reclaim socket fds. After success,
   `keep_hit_page_alive()` forks a keeper child (own process group,
   `oom_score_adj -1000`, parked) that holds copies of the fds; on failure
   `fork_page_keeper()` does the same for pinned pages. This removed the bad
   page panic. Log: `W2: hit page quarantined=1 keeper_pid=11861`.
2. **Zero the DEFEX bucket (v23+).** After the fake cred lands, do one 8-byte
   leaf-zero write to `creds_fast_hash + child_tgid*8` (`child_tgid <= 0x8000`
   here). This turns the child's DEFEX check into the allowed NULL-bucket
   path.
3. **Pair the routes and wait between them.** Each W2 attempt is one cred
   route followed by one bucket-zero route. The child is parked in `read()`
   and queried every 10 attempts, so a cred hit from one attempt and a zero
   hit from another can combine. A 1.5 s settle after a cred route keeps the
   next Kernelsnitch spray from freezing the phone (`prepare_good_kernel_page`
   was seen to freeze when the spray started immediately).
4. **v25 – root FIFO fallback for non-GKI 5.4.** The root script parses a KMI
   tag like `android13` from `uname -r`. `5.4.289-qgki-...` has none, so the
   script logged `cannot parse KMI from uname -r; starting temporary root
   shell` and started the FIFO worker:
   `mkfifo /data/local/tmp/lsprivilege/.root_cmd` (mode 666), output to
   `.root_out`, loop `cmd=$(cat .root_cmd); /system/bin/sh -c "$cmd"`.
   Since no KMI exists, no KernelSU module is loaded.
5. **More route tries per run and a longer attempt window.** `w1_attempts` and
   `w2_attempts` went from 25/30 to **90/90**; the attempt timeout became
   1800 s. Runs that stopped at 25/30 tries were wasting most of their
   probability.

### Step 6 – The low-load loop

Fresh boots on this phone show a 1-minute load of 18–26. A high load made the
race panic in `rt_mutex_adjust_prio_chain` much more often. The host loop was
changed to wait until the 1-minute load is below 8 before every attempt (up to
300 s, then start anyway) and to start a new boot's attempt only after the
phone came back and had been scanned again.

The final validation run (`boot_test7.log`) took **9 attempts over 7 boots**:

| Attempt | Start time | Load avg at start | Result |
|---|---|---|---|
| 1 | 13:55:35 | 7.51 | failed rc=0, phone panicked/rebooted |
| 2 | 14:00:10 | 7.91 | failed rc=0, phone panicked/rebooted |
| 3 | 14:07:02 | 7.55 | failed rc=1, no reboot (W1 missed all 90) |
| 4 | 14:13:03 | 7.91 | failed rc=0, phone panicked/rebooted |
| 5 | 14:21:11 | 7.93 | failed rc=0, phone panicked/rebooted |
| 6 | 14:30:02 | 7.77 | failed rc=1, no reboot (W1 missed all 90) |
| 7 | 14:35:34 | 7.98 | failed rc=0, phone panicked/rebooted |
| 8 | 14:42:33 | 7.72 | failed rc=0, phone panicked/rebooted |
| 9 | 14:49:40 | 7.64 | **ROOT OK at 14:59:23**, 30 s hold check passed at 15:00:14 |

Every attempt started with load between 7.51 and 7.98. Six of the eight
failures were kernel panics that rebooted the phone; two were clean misses in
W1. The load wait did not stop all panics, but the loop handled every reboot
by itself: wait for adb, wait for stable uptime, scan the new slide, patch a
new profile, wait for load, run again.

### Step 7 – The successful attempt (boot `553eb795`)

- Slide scan at 14:47:48: `caller pointers found: 51`,
  `candidate slide=0xc0000 matches=50`, `kernel_phys_load = 0xa0140000`.
- Attempt 9 started at 14:49:40 after load `7.64`.
- Log highlights from `run_9_553eb795.log`:
  - `W1: SELinux attempt 72/90` → **`[+] SELinux permissive`** at
    `T+279431 ms`. W1 needed 72 route tries.
  - `W1b: private scratch repair attempt 1/3` hit on the first try.
  - W2 pairing ran 10 attempts (each = one cred route + one DEFEX zero route):
    `W2: fake cred page attempt 10/90` → `W2: fake cred ids uid=0 euid=0
    fsuid=0` → **`[+] W2: fake cred root`**,
    `W2: hit page quarantined=1 keeper_pid=11861`.
  - `W2: DEFEX hash slot=0xffffffc013224a88 pid=23100`, then
    `W2: clearing DEFEX creds bucket` → `W2: DEFEX hash zero route 1/90`
    hit on the first try (the first try needed a Kernelsnitch retry, then
    succeeded).
  - `[+] no app seccomp filter (adb/shell flow); skipping W3`
  - `[T+579263 ms] exploit complete`
  - `handoff: child=23100 alive=1 sent=1 errno=0`,
    `handoff: root shell worker pid=17623`,
    `handoff: script open fd=3 errno=0 path=/data/local/tmp/lsprivilege/.lsprivilege_root.sh`
- The root script wrote its log, took the non-GKI fallback, and started the
  root FIFO at `/data/local/tmp/lsprivilege/.root_cmd`. Root answered the
  probe at 14:59:23.
- 30-second hold check (a FIFO probe every 2 s for 15 probes) passed at
  15:00:14. `adb shell id` through the FIFO showed `uid=0(root)` and
  `getenforce` showed `Permissive`.

An earlier successful W2 run (boot `df92ecac`, slide `0x120000`) hit W1 at
attempt 6 and W2 at attempt 10, and also produced a live FIFO. That run helped
prove the v25 design; the 9-attempt low-load run is the one with the full
loop statistics.

### Step 8 – Stage 2: Shizuku+ root mode and `su` bridges

After root holds, a phone-side setup script (`boot_setup.sh`) is sent through
the root FIFO. It runs as uid 0 with SELinux Permissive and does these steps:

1. **Root command listener.** Starts
   `nc -E -s 127.0.0.1 -p 47613 -L /system/bin/sh`. A small `su` shim
   (`/data/local/tmp/lsprivilege/su`) execs a client (`suc`) that connects to
   this listener. The client sends the command with a byte-count header and
   evaluates it in a subshell, so `exit` cannot kill the listener. The client
   forwards only a small environment allowlist and **not** `PATH`: forwarding
   a Termux `PATH` made the root shell run Termux's `coreutils`, which DEFEX
   killed with `[DEFEX] Safeplace violation`.
2. **Shizuku+ root starter.** Shizuku+'s root start tries to execute its
   starter (`libshizuku.so`) from `/data/app/...` as uid 0, and DEFEX kills
   that. Fix:
   - copy the starter to `/data/local/tmp/lsprivilege/shizuku_starter`;
   - bind-mount it over `/system/bin/procrank` (an allowlisted system path
     that Android does not use);
   - in `suc`, rewrite a command path matching
     `/data/app/.../lib/arm64/libshizuku.so` to `/system/bin/procrank`.
3. **Shizuku+ preferences.** In
   `/data/user_de/0/af.shizuku.plus.api/shared_prefs/settings.xml`, set
   `custom_su_path=/data/local/tmp/lsprivilege/su`,
   `root_auto_grant_enabled=true`, and turn off `root_to_adb_fallback`,
   `force_start_wadb`, `start_on_boot`, `watchdog`, `companion_fallback`,
   `auto_reconnect_mdns`. The old file is backed up first.
4. **Start the root server.** Kill the Shizuku+ app, the stock Shizuku app,
   old shell `shizuku_server` processes, old `shizuku_plus_server` processes
   and any process still holding the abstract socket
   `@shizuku_plus_server.instance`. Then run the app's starter through the
   bind-mounted path:
   `LD_LIBRARY_PATH=<app lib dir> timeout 20 /system/bin/procrank --apk=<base.apk>`.
   Check that `shizuku_plus_server` runs as `root`; retry up to 3 times.
   (Reason for the lock cleanup: a new server logs "Another
   shizuku_plus_server is already running" and exits when an old root shell
   inherited the lock-socket fd.)
5. **`su` in PATH for apps.** Mount a tmpfs over `/product/bin`, keep its
   original files, and add a `su` wrapper that calls the shim. Also point
   `/data/local/tmp/su` and Termux's `$PREFIX/bin/su` at the shim, keeping
   backups of the originals.
6. **Save the previous crash log.** Copy `/sys/fs/pstore/console-ramoops*` to
   `/data/local/tmp/lsprivilege/pstore_prev.txt` so the host can read it after
   the next root.

Verification after setup: `/data/local/tmp/su`, `/product/bin/su` and
`/data/local/tmp/lsprivilege/su` all returned `uid=0 rc=0`; the root `nc`
listener and root `shizuku_plus_server` were running; Shizuku+ home showed
"Shizuku+ is running — Service API 13.6 · root".

### Step 9 – The on-phone app (XCover Root)

A standalone app `org.xcover.root` ("XCover Root") was built with two buttons
and a live load display:

- **Load display:** reads `/proc/loadavg` directly every 2 s; shows the
  1-minute value big, plus 5-minute and 15-minute values. Green hint when the
  1-minute load is below 8, orange when 8 or higher. Fallback to the Shizuku
  user service if the direct read fails.
- **Shizuku user service (`XcoverService`):** runs in a separate process via
  Shizuku as shell uid 2000 with `Seccomp: 0`. It does file upload, the Java
  port of the slide scan, the profile patch, the attempt loop (wait for load
  below 8, run 30-min attempts, probe the FIFO every 2 s, hold check 30 s),
  and the FIFO write for stage 2.
- **Button 1 – Start root exploit:** uploads the assets (setup script, binary,
  kallsyms, base profile), runs the stage 1 loop, and re-runs it until root
  holds. Both buttons stay disabled while it runs and the screen is kept on.
  It cannot survive a kernel panic reboot; after a reboot you start Shizuku+,
  open the app, and press the button again.
- **Button 2 – Shizuku+ setup:** sends the setup command to the root FIFO
  through the user service (a direct app-to-FIFO open was unreliable on this
  phone), polls `boot_setup.log` until done, checks the three `su` paths from
  the app process, opens Shizuku+, and rechecks that the root server stays up.
- **Verified in the app:** slide scan on the current boot
  (`caller pointers found: 31`, `kallsyms loaded: 191742 symbols`,
  `candidate slide=0xc0000 matches=30`); stage 2 returned `code=0`, all three
  `su` paths returned `0` from the app process, and the root server was
  running; button 1 on an already-rooted boot reported "root is already active
  on this boot", passed the 30 s hold check and returned `code=0`.
- **Status at the time of writing:** the host-script path is verified
  end-to-end on a fresh boot (9-attempt run above). The app's stage 1 path
  from a fresh boot (wireless-debugging Shizuku+ mode, no root yet) was being
  tested on the phone and was not yet confirmed.

---

## 4. What failed, and why

| Failure | What the logs showed | Root cause | Fix |
|---|---|---|---|
| W2 never hit early on | W2 attempts ended with no fake cred | profile image addresses off by `kImageLinkDelta = 0x70000000` | use `kImageTextBase`-based addresses |
| Rooted child killed right away | `[DEFEX] [1]: credential violation`, stored shell creds vs current uid 0 | DEFEX fast-hash bucket still held old creds | zero `creds_fast_hash + tgid*8` after the cred swap |
| Panic right after DEFEX kill | `BUG: Bad page state`, `__dump_page` on the payload page | forged `slab_cache` on a freed order-3 page | pin page, keeper child holding reclaim fds, 1.5 s settle |
| Many runs quit early | `attempt N failed (rc=1)` after W1 #25 or #30 | hit rate ~1.5–2 % per route | 90/90 attempts, 1800 s window |
| Rebooting during attempts | `ro.boot.bootreason=kernel_panic,bug`; `rt_mutex_adjust_prio_chain+0x878` BUG or oops in `try_to_wake_up` from that function; one pstore showed `kernel BUG at drivers/soc/qcom/rpmh-rsc.c:767` in the battery service thread | race panics, made worse by high load; some panics are outside the exploit code | wait for load < 8 before each try; reboot handling in the loop |
| No root after W2 or wobbly root | root died within 30 s in early runs | unresolved kernel instability after root; the bucket-zero and page-pin fixes made it hold for the full 30 s check | 30 s hold check gates stage 2 |
| Root script did nothing useful | `cannot parse KMI from uname -r`; no module | non-GKI 5.4 kernel has no `androidN` KMI; KernelSU late-load not possible | v25 FIFO fallback |
| Root command "Killed" | `[DEFEX] Safeplace violation` on Termux `coreutils` | forwarded Termux `PATH` ran a `/data` binary as uid 0 | root shell forces system `PATH` |
| Shizuku+ "Killed" at root start | DEFEX kills uid 0 exec from `/data/app/.../libshizuku.so` | starter runs from app data dir | bind-mount starter over `/system/bin/procrank` and rewrite the path |
| Shizuku+ root server exits after ~3 s | "Another shizuku_plus_server is already running" | old root shell inherited the lock socket `@shizuku_plus_server.instance` | kill old servers and lock holders before starting |
| Two exploit runs at once | interleaved logs, chaos | leftover process from a killed run | kill binary by name before each attempt |

The pstore of some early reboots showed the reset was not always the exploit
itself: one panic happened in `rpmh-rsc.c` in the battery service thread
during a battery I2C read. Other panics happened inside the exploit (for
example in W2 right after a route). The trigger for those was not fully
identified.

---

## 5. Numbers and observations

- Route hit rate: about **1.5–2 %** per try (matches the earlier estimate of
  4 hits in ~250 routes).
- Final low-load test: **9 attempts, 7 boots, 6 panics**, success on attempt
  9. W1 took **72 of 90** tries, W2 took **10 of 90** paired attempts, W1b
  and the final DEFEX bucket zero each hit on their first try.
- Exploit runtime on the winning attempt: **579 s** (from `T+0` to exploit
  complete); W1 finished at `T+279 s`; the kernel survived through W2 and
  handoff.
- Profile attempts: W1 90, W2 90, one consumer call per attempt.
- Load waits: every attempt started at 7.51–7.98. Fresh boot load was 18–26.
- Slide scan: 51 caller pointers → candidate `0xc0000` with 50 matching
  votes vs 1 for the runner-up; scan on a settled boot took a few seconds
  (capture 4 s + kallsyms parse/vote).
- Direct FIFO open from the app process was unreliable: a blocking
  `ParcelFileDescriptor.open` hung for more than 5 s, and a non-blocking
  `Os.open` returned ENXIO. The app therefore writes to the FIFO through the
  Shizuku shell user service, which works.
- Root state after stage 2: `uid=0`, SELinux `Permissive`, root `nc` listener
  on `127.0.0.1:47613`, root `shizuku_plus_server`, Shizuku+ home showing
  `Service API 13.6 · root`, and `su` working from `/data/local/tmp/su`,
  `/product/bin/su` and `/data/local/tmp/lsprivilege/su`.

---

## 6. Limits and open issues

- **Temporary only.** Reboot removes root; SELinux returns to Enforcing; the
  KASLR slide changes. There is no persistent root manager: official KernelSU
  LKM/late-load is GKI 5.10+; non-GKI 5.4 has no `androidN` KMI, so the root
  script stops after root is obtained.
- **Panics remain.** Load waiting lowers panic frequency but does not remove
  it: the 9-attempt run still had 6 panics. Some panics happen inside W1/W2
  (`rt_mutex_adjust_prio_chain` BUG/oops), and at least one earlier panic was
  in the battery driver, unrelated to the exploit code.
- **Not fully explained:** in a few early runs root came up and the phone reset
  about 1–3 minutes later with `bootreason=reboot` and no panic in pstore.
  The pin/keeper fixes were added for the bad-page panic; whether they cover
  this reset is not proven.
- **App fresh-boot test:** at the time of writing, button 1 on a fresh boot
  (Shizuku+ in wireless-debugging shell mode, no root yet) had not been
  confirmed. The host-script path is confirmed; the app's scan, stage 2, and
  already-rooted stage 1 paths are confirmed.
- **Root shell restrictions:** DEFEX still kills uid 0 execs of binaries in
  `/data`; use system binaries or `/system/bin/sh` scripts. `am` from the root
  shell is blocked; start components from adb shell or an app. `kdp_enable`
  is read-only; KDP accepted the forged cred, DEFEX was the blocker.
- **Phone-specific pieces:** the profile offsets, symbol addresses,
  `kernel_phys_load` base `0xa0080000`, CPU pair 0/1, and the slide-scan
  event/record layout belong to this build. They do not transfer to another
  kernel build without re-extracting a profile and re-verifying.

---

## 7. Artifacts from this work

| Item | Purpose |
|---|---|
| `profile.conf` / `profile_base.bin` | clean LSPrivilege binary profile for `5.4.289-qgki-32200428-abG736USQSEGZE1` |
| `xcover-mkprofile.py` | patches a profile copy per boot (`w1=90`, `w2=90`, CPU 0/1, `kernel_phys_load`) |
| `xcover_fix_slide.py` | tracefs slide scan + profile write (host) |
| `lsprivilege_xcover_v25` (863,280 bytes) | exploit binary with DEFEX bucket zero, page pinning/keeper, W2 pairing and settle wait, FIFO root-script fallback |
| `xcover-root.sh` | host loop: wait for boot, scan slide, patch profile, wait for load < 8, run attempts, reboot handling, 30 s hold check, stage 2 |
| `boot_setup.sh` / `verify.sh` | stage 2 root setup (listener, Shizuku+ starter bind-mount, prefs, root server, su bridges) and its check |
| `su` / `suc` | root shim client (connects to the root listener; rewrites the Shizuku+ starter path) |
| `shizuku_starter` | copy of Shizuku+'s `libshizuku.so` starter, bind-mounted over `/system/bin/procrank` |
| `XCoverRoot.apk` (`org.xcover.root`) | on-phone app: load display, stage 1 button, stage 2 button, built with Shizuku API 13.1.5 |
| `run_9_553eb795.log` | log of the winning attempt on boot `553eb795` (slide `0xc0000`) |
| `boot_test7.log` | the 9-attempt low-load loop run |
| `slide_*.log` | per-boot slide scan results |
| `kallsyms.txt` | 191,742 symbols for the build (10,258,959 bytes plain text) |

---

## 8. Credits

- [LSPosed/LSPrivilege](https://github.com/LSPosed/LSPrivilege) for the exploit
  app, the CVE-2026-43499 backend, the extractor and the profile format. The
  project credits NebuSec/CyberMeowfia, JoinChang/ghostlock-oneplus, and
  x-spy/CVE-2026-43499-popsicle.
- Public Samsung 5.4.x research that helped with DEFEX/KDP and profile work:
  `BuSung-dev/Root-My-Galaxy-Payloads` /
  `Sarpmanon/r9q-root-my-galaxy-payloads`, `yoro1836/SamTimer`, and the
  KernelSU Samsung KDP/RKP/DEFEX patch by BuSung.
- Device-specific work described in this report: tracefs KASLR slide scan,
  per-boot profile patching, low-load attempt loop, DEFEX fast-hash bucket
  clear, payload page pinning/keeper child, non-GKI root FIFO fallback, host
  script, Shizuku+ root bridge, and the XCover Root app.