"""Lab payload: scan another process's writable memory for a marker string by
reading /proc/<pid>/mem, the way credential scrapers such as MimiPenguin do.
Usage: python3 proc_mem_scan.py PID MARKER"""
import re
import sys

pid, marker = int(sys.argv[1]), sys.argv[2].encode()
found = 0
with open(f"/proc/{pid}/maps") as maps, open(f"/proc/{pid}/mem", "rb", 0) as mem:
    for line in maps:
        m = re.match(r"([0-9a-f]+)-([0-9a-f]+) rw", line)
        if not m:
            continue
        start, end = int(m.group(1), 16), int(m.group(2), 16)
        try:
            mem.seek(start)
            chunk = mem.read(end - start)
        except (OSError, ValueError, OverflowError):
            continue
        found += chunk.count(marker)
print(f"marker found {found} times")
