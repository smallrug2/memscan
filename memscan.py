"""Cross-platform read-only process-memory scanner (multi-pass).

The workflow mirrors Cheat Engine's, minus the writing (this tool never
writes to another process):

  scan      find every aligned slot in readable memory holding a value;
            save the candidate addresses *and* the values seen to a hits
            file.
  refilter  re-read the saved candidates and narrow them down: keep the
            ones now holding a new exact value, or compare against the
            stored value (changed / unchanged / increased / decreased).
            Survivors can be saved again with --out, so passes chain.
  dump      print the current value at every saved candidate address.

Value types: f32, f64, i32, i64, u32, u64, and pattern (raw bytes given
as hex). Float scans can use --epsilon (tolerance) or --range MIN,MAX
instead of an exact byte match.

Usage:
  python memscan.py scan --proc NAME_OR_PID --value 100.0 --out hits.bin
  python memscan.py scan --proc game.exe --type i32 --value 250
  python memscan.py refilter --proc NAME_OR_PID --mode decreased --in hits.bin --out hits2.bin
  python memscan.py dump --proc NAME_OR_PID --in hits.bin

Backends: Windows via ctypes (OpenProcess/ReadProcessMemory/VirtualQueryEx),
  Linux via /proc/PID/maps + /proc/PID/mem. Read-only: never writes memory.
  macOS is NOT supported for memory reads (no /proc); the script exits
  cleanly with an explanation there.
Platform notes: process lookup uses tasklist on Windows, pgrep on Linux/macOS.
Hits files: format v2 (magic MSH2) stores the value type and the value seen
  at each address; v1 files from memscan 1.x still load (addresses only,
  so compare modes ask for a fresh scan).
"""
import argparse
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

__version__ = "2.0.0"

MAX_HITS = 400000
CHUNK = 4 * 1024 * 1024      # read memory in 4 MiB pieces
OVERLAP = 64                 # bytes of lookahead so values straddling a
                             # chunk boundary are still found whole
MAX_PATTERN = 32             # longest raw byte pattern accepted

U64 = struct.Struct("<Q")

# name -> (struct format, size, type code, is_float)
TYPES = {
    "f32": ("<f", 4, 1, True),
    "f64": ("<d", 8, 2, True),
    "i32": ("<i", 4, 3, False),
    "i64": ("<q", 8, 4, False),
    "u32": ("<I", 4, 5, False),
    "u64": ("<Q", 8, 6, False),
}
CODE_TO_TYPE = {v[2]: k for k, v in TYPES.items()}
PATTERN_CODE = 7


def default_hits_path():
    return str(Path.home() / "memscan_hits.bin")


def parse_value(type_name, text):
    """Parse a --value string for a type; return raw bytes to look for."""
    if type_name == "pattern":
        try:
            raw = bytes.fromhex(text.replace(" ", ""))
        except ValueError:
            raise ValueError("pattern must be hex bytes, e.g. 'DE AD BE EF'")
        if not raw:
            raise ValueError("pattern is empty")
        if len(raw) > MAX_PATTERN:
            raise ValueError("pattern too long (max %d bytes)" % MAX_PATTERN)
        return raw
    fmt = TYPES[type_name][0]
    try:
        if TYPES[type_name][3]:
            value = float(text)
        else:
            value = int(text, 0)
    except ValueError:
        raise ValueError("bad %s value: %r" % (type_name, text))
    try:
        return struct.pack(fmt, value)
    except (struct.error, OverflowError) as e:
        raise ValueError("bad %s value: %s" % (type_name, e))


def parse_range(text):
    """Parse a --range MIN,MAX string into (lo, hi) floats."""
    try:
        lo_s, hi_s = text.split(",", 1)
        lo, hi = float(lo_s), float(hi_s)
    except ValueError:
        raise ValueError("range must look like MIN,MAX (e.g. 90.0,110.5)")
    if lo > hi:
        raise ValueError("range minimum is above the maximum")
    return lo, hi


def unpack_value(type_name, raw):
    return struct.unpack(TYPES[type_name][0], raw[:TYPES[type_name][1]])[0]


# ---------------- process lookup ----------------

def resolve_pid(proc):
    """Accept a PID or process name; return int PID or None."""
    s = str(proc).strip()
    if s.isdigit():
        pid = int(s)
        if _pid_exists(pid):
            return pid
        return None
    if os.name == "nt":
        return _pidof_windows(s)
    return _pidof_linux(s)


def _pid_exists(pid):
    """Check a PID exists without touching the process.

    NOTE: os.kill(pid, 0) must NOT be used on Windows: signal 0 equals
    CTRL_C_EVENT there, so it can deliver Ctrl+C to the target's console
    instead of merely probing. Use OpenProcess on Windows instead.
    """
    if os.name == "nt":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            k32.OpenProcess.restype = ctypes.c_void_p
            k32.CloseHandle.argtypes = [ctypes.c_void_p]
            h = k32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
            if not h:
                return False
            k32.CloseHandle(h)
            return True
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _pidof_windows(name):
    # Try tasklist CSV first, fall back to PowerShell Get-Process.
    try:
        out = subprocess.check_output(
            ["tasklist", "/FI", "IMAGENAME eq " + name, "/FO", "CSV"],
            text=True, stderr=subprocess.DEVNULL, timeout=15)
        for line in out.splitlines()[1:]:
            line = line.strip()
            if not line:
                continue
            parts = [p.strip('"') for p in line.split('","')]
            if len(parts) >= 2 and parts[1].strip('"').isdigit():
                return int(parts[1].strip('"'))
    except Exception:
        pass
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             "Get-Process -Name '%s' -ErrorAction SilentlyContinue | "
             "Select-Object -ExpandProperty Id" % name.replace("'", "''").replace(".exe", "")],
            text=True, stderr=subprocess.DEVNULL, timeout=15)
        for line in out.splitlines():
            line = line.strip()
            if line.isdigit():
                return int(line)
    except Exception:
        pass
    return None


def _pidof_linux(name):
    for args in (["pgrep", "-x", name], ["pgrep", "-f", name]):
        try:
            out = subprocess.check_output(args, text=True,
                                          stderr=subprocess.DEVNULL, timeout=15)
            for line in out.splitlines():
                line = line.strip()
                if line.isdigit():
                    return int(line)
        except Exception:
            continue
    return None


# ---------------- matching ----------------

class Matcher:
    """Decides whether one memory slot is a hit.

    Three flavours:
      exact   raw bytes equal the target (fast path uses bytes.find)
      epsilon numeric value within +/- eps of the target (float types)
      range   numeric value between lo and hi inclusive
    """

    def __init__(self, type_name, target_raw, epsilon=None, value_range=None):
        self.type_name = type_name
        self.target = target_raw
        self.epsilon = epsilon
        self.range = value_range
        if type_name == "pattern":
            self.size = len(target_raw)
            self.align = 1
        else:
            self.size = TYPES[type_name][1]
            self.align = self.size
        self.numeric = (epsilon is not None or value_range is not None)

    def matches(self, raw):
        if not self.numeric:
            return raw[:self.size] == self.target
        value = unpack_value(self.type_name, raw)
        if self.range is not None:
            return self.range[0] <= value <= self.range[1]
        target = unpack_value(self.type_name, self.target)
        return abs(value - target) <= self.epsilon

    def find_in(self, data, base):
        """Yield (address, raw slot bytes) for every hit in one chunk.

        data starts at absolute address base. Only hits starting inside
        the first CHUNK bytes are yielded; the caller feeds OVERLAP extra
        bytes past each chunk so boundary straddlers are seen whole here
        and not double-counted by the next chunk.
        """
        limit = min(len(data), CHUNK)
        if not self.numeric:
            off = 0
            while True:
                off = data.find(self.target, off)
                if off < 0 or off >= limit:
                    return
                if off % self.align == 0:
                    yield base + off, data[off:off + self.size]
                off += 1
        else:
            fmt, size = TYPES[self.type_name][0], self.size
            usable = (limit // size) * size
            for i, (value,) in enumerate(struct.iter_unpack(fmt, data[:usable])):
                if self.range is not None:
                    ok = self.range[0] <= value <= self.range[1]
                else:
                    target = unpack_value(self.type_name, self.target)
                    ok = abs(value - target) <= self.epsilon
                if ok:
                    off = i * size
                    yield base + off, data[off:off + size]


# ---------------- Windows backend (ctypes) ----------------

def _win_handle():
    """Return (ctypes, kernel32) with 64-bit-safe prototypes set."""
    import ctypes
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.restype = ctypes.c_void_p
    k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_bool, ctypes.c_uint32]
    k32.CloseHandle.restype = ctypes.c_bool
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.VirtualQueryEx.restype = ctypes.c_size_t
    k32.VirtualQueryEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                   ctypes.c_void_p, ctypes.c_size_t]
    k32.ReadProcessMemory.restype = ctypes.c_bool
    k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_void_p, ctypes.c_size_t,
                                      ctypes.POINTER(ctypes.c_size_t)]
    return ctypes, k32


def win_open(pid):
    _, k32 = _win_handle()
    h = k32.OpenProcess(0x0400 | 0x0010, False, pid)  # QUERY_INFORMATION | VM_READ
    if not h:
        raise OSError("OpenProcess failed for pid %d" % pid)
    return h


def win_regions(k32, h):
    """Yield (base, size) of committed private readable regions."""
    import ctypes
    MEM_COMMIT = 0x1000
    MEM_PRIVATE = 0x20000
    PAGE_GUARD = 0x100
    # Readable data/code protections (low byte of Protect); NOACCESS excluded,
    # guard pages excluded separately. NOTE: this deliberately differs from an
    # early draft that masked with 0xF0 (which wrongly dropped plain
    # PAGE_READWRITE heap where game values actually live).
    READABLE = (0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80)
    MAX_ADDR = 0x7FFFFFFFFFFF

    class MI(ctypes.Structure):
        _fields_ = [("BaseAddress", ctypes.c_void_p),
                    ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", ctypes.c_uint32),
                    ("RegionSize", ctypes.c_size_t),
                    ("State", ctypes.c_uint32),
                    ("Protect", ctypes.c_uint32),
                    ("Type", ctypes.c_uint32)]

    mi, addr = MI(), 0
    while True:
        if k32.VirtualQueryEx(h, ctypes.c_void_p(addr),
                              ctypes.byref(mi), ctypes.sizeof(mi)) == 0:
            return
        base = mi.BaseAddress or 0
        if (mi.State == MEM_COMMIT and mi.Type == MEM_PRIVATE
                and (mi.Protect & 0xFF) in READABLE
                and not (mi.Protect & PAGE_GUARD)
                and 0 < mi.RegionSize < 0x40000000):
            yield base, mi.RegionSize
        nxt = base + mi.RegionSize
        if nxt <= addr or nxt >= MAX_ADDR:
            return
        addr = nxt


def win_read(k32, h, addr, size):
    """Read up to size bytes; return whatever could be read (may be short)."""
    import ctypes
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got))
    if not ok or got.value == 0:
        return b""
    return buf.raw[:got.value]


def win_scan(pid, matcher):
    _, k32 = _win_handle()
    h = win_open(pid)
    try:
        return scan_regions(win_regions(k32, h),
                            lambda a, n: win_read(k32, h, a, n), matcher)
    finally:
        k32.CloseHandle(h)


def win_read_slots(pid, addrs, size):
    _, k32 = _win_handle()
    h = win_open(pid)
    try:
        out = {}
        for a in addrs:
            data = win_read(k32, h, a, size)
            if len(data) == size:
                out[a] = data
        return out
    finally:
        k32.CloseHandle(h)


# ---------------- Linux backend (/proc) ----------------

def linux_regions(pid):
    """Parse /proc/PID/maps; return [(start, size)] of readable regions."""
    regions = []
    try:
        with open("/proc/%d/maps" % pid, "r") as f:
            for line in f:
                try:
                    rng, perms = line.split()[:2]
                    if "r" not in perms:
                        continue
                    s, e = rng.split("-")
                    start, end = int(s, 16), int(e, 16)
                    size = end - start
                    if 0 < size < 0x40000000:
                        regions.append((start, size))
                except (ValueError, IndexError):
                    continue
    except OSError as e:
        raise OSError("cannot read /proc/%d/maps: %s" % (pid, e))
    return regions


def _linux_open_mem(pid):
    try:
        return os.open("/proc/%d/mem" % pid, os.O_RDONLY)
    except OSError as e:
        raise OSError("cannot open /proc/%d/mem (need ptrace rights / same user): %s" % (pid, e))


def linux_scan(pid, matcher):
    regions = linux_regions(pid)
    fd = _linux_open_mem(pid)
    try:
        def read_at(addr, n):
            try:
                return os.pread(fd, n, addr)
            except OSError:
                return b""
        return scan_regions(regions, read_at, matcher)
    finally:
        os.close(fd)


def linux_read_slots(pid, addrs, size):
    fd = _linux_open_mem(pid)
    try:
        out = {}
        for a in addrs:
            try:
                data = os.pread(fd, size, a)
            except OSError:
                continue
            if len(data) == size:
                out[a] = data
        return out
    finally:
        os.close(fd)


# ---------------- shared scan driver ----------------

def scan_regions(regions, read_at, matcher):
    """Walk regions in chunks; return (hits, regions_seen, bytes_seen).

    hits is a list of (address, raw value bytes). read_at(addr, n) returns
    up to n bytes starting at addr (short reads are fine).
    """
    hits, n_regions, n_bytes = [], 0, 0
    for base, size in regions:
        n_regions += 1
        off = 0
        while off < size:
            want = min(CHUNK + OVERLAP, size - off)
            data = read_at(base + off, want)
            if not data:
                break  # region vanished or went unreadable mid-scan
            n_bytes += len(data)
            for addr, raw in matcher.find_in(data, base + off):
                # find_in only reports hits starting in the first CHUNK
                # bytes; drop any that fall outside this region.
                if addr - base < size:
                    hits.append((addr, raw))
                    if len(hits) >= MAX_HITS:
                        return hits, n_regions, n_bytes
            if len(data) < want:
                break  # short read: rest of the region is not readable
            off += CHUNK
    return hits, n_regions, n_bytes


def read_slots(pid, addrs, size):
    if os.name == "nt":
        return win_read_slots(pid, addrs, size)
    return linux_read_slots(pid, addrs, size)


def scan_process(pid, matcher):
    if os.name == "nt":
        return win_scan(pid, matcher)
    return linux_scan(pid, matcher)


# ---------------- hits file (v2, reads v1) ----------------
# v2 layout: "MSH2" | type code (1) | value length (1) | reserved (2) |
#            count (u64) | per hit: address (u64) + value slot (8 bytes,
#            raw value bytes zero-padded on the right).
# v1 layout (memscan 1.x): count (u64) | addresses (u64 each), f32 implied,
#            no stored values.

def save_hits(path, type_name, hits):
    if type_name == "pattern":
        code, vlen = PATTERN_CODE, hits[0][1].__len__() if hits else 0
    else:
        code, vlen = TYPES[type_name][2], TYPES[type_name][1]
    with open(path, "wb") as f:
        f.write(b"MSH2")
        f.write(bytes([code, vlen, 0, 0]))
        f.write(U64.pack(len(hits)))
        for addr, raw in hits:
            f.write(U64.pack(addr))
            f.write(raw[:8].ljust(8, b"\x00"))


def load_hits(path):
    """Return (type_name, value_len, [(addr, raw value or None)])."""
    blob = Path(path).read_bytes()
    if blob[:4] == b"MSH2":
        if len(blob) < 16:
            raise ValueError("hits file too small: %s" % path)
        code, vlen = blob[4], blob[5]
        (n,) = U64.unpack_from(blob, 8)
        if 16 + n * 16 != len(blob):
            raise ValueError("hits file corrupt: header says %d but size is %d"
                             % (n, len(blob)))
        type_name = "pattern" if code == PATTERN_CODE else CODE_TO_TYPE.get(code)
        if type_name is None:
            raise ValueError("hits file has unknown type code %d" % code)
        hits = []
        for i in range(n):
            addr, = U64.unpack_from(blob, 16 + i * 16)
            slot = blob[16 + i * 16 + 8:16 + i * 16 + 16]
            hits.append((addr, slot[:vlen]))
        return type_name, vlen, hits
    # v1 fallback
    if len(blob) < 8:
        raise ValueError("hits file too small: %s" % path)
    (n,) = U64.unpack_from(blob, 0)
    if 8 + n * 8 != len(blob):
        raise ValueError("hits file corrupt: header says %d but size is %d" % (n, len(blob)))
    return "f32", 4, [(U64.unpack_from(blob, 8 + i * 8)[0], None) for i in range(n)]


# ---------------- commands ----------------

def _check_platform():
    if sys.platform == "darwin":
        print("error: memory scanning is not supported on macOS (no /proc); "
              "Windows and Linux only", file=sys.stderr)
        return False
    return True


def _resolve_or_fail(proc):
    pid = resolve_pid(proc)
    if pid is None:
        print("error: process not found: %s" % proc, file=sys.stderr)
    return pid


def build_matcher(args):
    """Build a Matcher from scan arguments; ValueError on bad input."""
    if args.range is not None:
        if args.type == "pattern":
            raise ValueError("--range needs a numeric type, not pattern")
        lo, hi = parse_range(args.range)
        # target bytes unused by range matching; pack the low end as filler
        filler = parse_value(args.type, repr(lo))
        return Matcher(args.type, filler, value_range=(lo, hi))
    value_text = args.value
    if value_text is None:
        value_text = args.float_value
    if value_text is None:
        raise ValueError("scan needs --value (or --range)")
    target = parse_value(args.type, str(value_text))
    eps = args.epsilon
    if eps is not None and args.type == "pattern":
        raise ValueError("--epsilon needs a numeric type, not pattern")
    return Matcher(args.type, target, epsilon=eps)


def do_scan(args):
    pid = _resolve_or_fail(args.proc)
    if pid is None or not _check_platform():
        return 1
    try:
        matcher = build_matcher(args)
    except ValueError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    started = time.monotonic()
    try:
        hits, n_regions, n_bytes = scan_process(pid, matcher)
    except OSError as e:
        print("error: scan failed: %s" % e, file=sys.stderr)
        return 1
    try:
        save_hits(Path(args.out), args.type, hits)
    except OSError as e:
        print("error: cannot write %s: %s" % (args.out, e), file=sys.stderr)
        return 1
    elapsed = time.monotonic() - started
    print("scan candidates: %d (pid %d, %s) -> %s"
          % (len(hits), pid, args.type, args.out))
    print("scanned %d regions, %.1f MiB in %.1fs"
          % (n_regions, n_bytes / 1048576.0, elapsed))
    if len(hits) >= MAX_HITS:
        print("note: hit cap %d reached; narrow the value or use --range" % MAX_HITS)
    return 0


def do_refilter(args):
    pid = _resolve_or_fail(args.proc)
    if pid is None or not _check_platform():
        return 1
    try:
        type_name, vlen, hits = load_hits(args.hits_in)
    except (OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    size = len(hits[0][1]) if hits and hits[0][1] is not None else vlen
    if type_name == "pattern":
        size = vlen
    elif hits and hits[0][1] is not None:
        size = TYPES[type_name][1]
    current = read_slots(pid, [a for a, _ in hits], size) \
        if hits else {}

    mode = args.mode or "exact"
    target = None
    if mode == "exact":
        value_text = args.value if args.value is not None else args.float_value
        if value_text is None:
            print("error: exact refilter needs --value", file=sys.stderr)
            return 1
        try:
            target = parse_value(type_name, str(value_text))
        except ValueError as e:
            print("error: %s" % e, file=sys.stderr)
            return 1
    elif any(old is None for _, old in hits):
        print("error: --mode %s needs the values stored by a memscan 2.x scan; "
              "this hits file is from 1.x, run scan again first" % mode,
              file=sys.stderr)
        return 1
    if mode in ("increased", "decreased") and type_name == "pattern":
        print("error: --mode %s does not apply to pattern hits" % mode,
              file=sys.stderr)
        return 1

    survivors = []
    for addr, old in hits:
        raw = current.get(addr)
        if raw is None:
            continue  # address no longer readable; drop it
        if mode == "exact":
            if args.epsilon is not None and type_name != "pattern":
                keep = abs(unpack_value(type_name, raw)
                           - unpack_value(type_name, target)) <= args.epsilon
            else:
                keep = raw == target
        elif mode == "changed":
            keep = raw != old
        elif mode == "unchanged":
            keep = raw == old
        elif mode == "increased":
            keep = unpack_value(type_name, raw) > unpack_value(type_name, old)
        else:  # decreased
            keep = unpack_value(type_name, raw) < unpack_value(type_name, old)
        if keep:
            survivors.append((addr, raw))

    print("survivors: %d / %d (mode %s)" % (len(survivors), len(hits), mode))
    for addr, _ in survivors[:40]:
        print(hex(addr))
    if args.out:
        try:
            save_hits(Path(args.out), type_name, survivors)
        except OSError as e:
            print("error: cannot write %s: %s" % (args.out, e), file=sys.stderr)
            return 1
        print("saved -> %s" % args.out)
    return 0


def do_dump(args):
    pid = _resolve_or_fail(args.proc)
    if pid is None or not _check_platform():
        return 1
    try:
        type_name, vlen, hits = load_hits(args.hits_in)
    except (OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    size = vlen if type_name == "pattern" else TYPES[type_name][1]
    current = read_slots(pid, [a for a, _ in hits], size) if hits else {}
    shown = 0
    for addr, _ in hits:
        raw = current.get(addr)
        if raw is None:
            print("%s  <unreadable>" % hex(addr))
            continue
        if type_name == "pattern":
            print("%s  %s" % (hex(addr), raw.hex(" ")))
        else:
            print("%s  %s" % (hex(addr), unpack_value(type_name, raw)))
        shown += 1
    print("readable: %d / %d" % (shown, len(hits)))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Read-only process-memory scanner (scan / refilter / dump).")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan memory for a value, save candidates + values seen")
    s.add_argument("--proc", required=True, help="process name or PID")
    s.add_argument("--type", default="f32", choices=list(TYPES) + ["pattern"],
                   help="value type (default f32)")
    s.add_argument("--value", help="value to scan for (hex string for --type pattern)")
    s.add_argument("--float", dest="float_value", type=float,
                   help="legacy alias: float value for --type f32")
    s.add_argument("--epsilon", type=float,
                   help="match floats within +/- this tolerance")
    s.add_argument("--range", help="match numbers in MIN,MAX instead of an exact value")
    s.add_argument("--out", default=default_hits_path(), help="hits output file")
    s.set_defaults(func=do_scan)

    r = sub.add_parser("refilter", help="narrow saved candidates by new value or comparison")
    r.add_argument("--proc", required=True, help="process name or PID")
    r.add_argument("--value", help="current value (exact mode)")
    r.add_argument("--float", dest="float_value", type=float,
                   help="legacy alias: current float value (exact mode)")
    r.add_argument("--epsilon", type=float,
                   help="tolerance for exact mode on float types")
    r.add_argument("--mode", choices=["exact", "changed", "unchanged",
                                     "increased", "decreased"],
                   default="exact",
                   help="exact needs --value; the rest compare with the stored scan values")
    r.add_argument("--in", dest="hits_in", required=True, help="hits file from scan")
    r.add_argument("--out", help="save survivors to this hits file (chain passes)")
    r.set_defaults(func=do_refilter)

    d = sub.add_parser("dump", help="print the current value at every saved candidate")
    d.add_argument("--proc", required=True, help="process name or PID")
    d.add_argument("--in", dest="hits_in", required=True, help="hits file from scan")
    d.set_defaults(func=do_dump)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
