# Skyline logger race

`logger-mutex` = `main` (upstream `2eb226f`) + one patch commit + this file.

## Where

`source/skyline/logger/Logger.cpp` (`AddToQueue`, `Logger::Flush`) at skyline-dev/skyline `2eb226f`
(libeiffel `c7ad1cb`). Stock binary `exefs/subsdk9` sha256 `9959ecb1…`; text offsets: `Log` 0x5610,
`push_back` 0x54c0, `Flush` 0x551c, `strlen` 0x559c.

## Problem

A plugin thread that logs through Skyline (`skyline_tcp_send_raw`, `println!`) can corrupt Skyline's log queue
while Skyline's logger thread drains it. Eden shows `Unmapped Read64 @ 0x0` and garbage `OutputDebugString`
lines; on console the same defect is a crash in `strlen` at subsdk9+0x559c. Present in stock Skyline.

## Cause

One global `std::queue<char*>` (a `std::deque`), no lock. Callers `push_back` on their own thread (`Log`);
the logger thread (`Flush`, every 100 ms) does `front` → `strlen` → `SendRaw` → `delete` → `pop`.
Overlapping pushes and pops tear the deque's block map, so the drain runs `strlen`/`delete` on garbage
pointers. `nn::os::LockMutex` appears in the stock binary only inside `A64HookFunction`.

## Fix

One recursive `nn::os` mutex (`g_msgQueueMutex`), initialised first in `skyline_main` (hooks log before the
logger exists). `AddToQueue` pushes under it; `Flush` takes one line per lock hold (`TakeFromQueue`, with an
empty/null check) and sends and deletes outside the lock. 3 files, +36/−4, no new imports.

## Verification

Proven:
- Stock rebuild of `2eb226f` + libeiffel `c7ad1cb` (devkitA64 r29.2-1, libnx 4.12.0-1) is byte-identical to the
  card's `subsdk9` (`9959ecb1…`) and `main.npdm` (`09538851…`).
- The patch applies cleanly and builds: `subsdk9` `ca627e6a…` (47,893 B), same 9 upstream warnings.
- Stock Skyline reproduces the race on demand in Eden (W6 run s71: unmapped reads within 90 ms, then a hang).
- Eden, card plugin set (16 NROs), stress 2 × 10,000 lines (2026-11-01):

  | Skyline | Lines delivered | Unmapped reads | Garbage strings | Outcome |
  | --- | --- | --- | --- | --- |
  | stock `9959ecb1…` | 7,364 / 9,802 (+581 duplicates); 105 / 933 | 38 (16 writes); 290 (127 below 0x1000) | 1,414; 37 | hang; guest panic |
  | patched `ca627e6a…` | 10,000 / 10,000 in order (×2 runs) | 0 | 0 | Training → match → results → CSS, 60 fps |

  Plugin install lines unchanged; 17/17 plugin mains finish. Not run on a console.

## Reproduce

```
Arrange  Eden profile with the stock subsdk9 (9959ecb1…) and a plugin that starts two threads pinned to
         cores 1 and 2 (the logger thread's ideal core is 0; writers sharing core 0 did not reproduce it).
Act      each thread: 10,000 × skyline_tcp_send_raw(line, len), tight loop, while the logger thread drains.
Assert   stock: Eden logs unmapped reads below 0x1000 (1,130 in s71) and empty/garbage OutputDebugString
         within ~90 ms, then the game hangs.   logger-mutex: zero, every line delivered once, in order.
```
