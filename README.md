Cross-Platform Memory Scanner (memscan.py)
Curated by: smallrug2
License: MIT (see LICENSE file)


## What it does
Read-only process-memory scanner in the Cheat Engine workflow, minus the
writing - this tool never writes to another process:

  1. scan      find every address holding a value, save the candidates
               *and* the values seen to a hits file.
  2. refilter  after the value changes in the target, narrow the list:
               exact new value, or changed / unchanged / increased /
               decreased compared with the stored scan values. Survivors
               can be saved again (--out), so passes chain as many times
               as you need.
  3. dump      print the current value at every saved candidate address.

Value types: f32, f64, i32, i64, u32, u64, plus pattern (raw bytes as hex).
Float scans support --epsilon (tolerance) and --range MIN,MAX matching.
Windows reads memory in chunks, so partially unreadable regions no longer
get skipped whole. Hits files are format v2; memscan 1.x hits files still
load (addresses only, so the compare modes ask for a fresh scan).


## Requirements
Python 3.8+ only - no extra packages needed (stdlib only).


## How to run
    python memscan.py --help
    python memscan.py scan --proc notepad.exe --value 100.0 --out hits.bin
    python memscan.py scan --proc game.exe --type i32 --value 250 --out hits.bin
    python memscan.py scan --proc game.exe --type pattern --value "DE AD BE EF"
    python memscan.py refilter --proc notepad.exe --value 150.0 --in hits.bin --out hits2.bin
    python memscan.py refilter --proc notepad.exe --mode decreased --in hits.bin
    python memscan.py dump --proc notepad.exe --in hits.bin

(--float still works as a legacy alias for --value with the default f32 type.)


## Platform
Windows + Linux: yes (ctypes backend on Windows, /proc on Linux). macOS:
process lookup works, memory reading is unsupported (no /proc) - the script
says so and exits cleanly.


## Credits
- If this script helped you, a star on the repo is appreciated.
