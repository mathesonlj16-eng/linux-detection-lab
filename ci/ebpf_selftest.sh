#!/usr/bin/env bash
# Quick check of what the eBPF probes see on this kernel. Run as root.
set -u
cat /etc/os-release | grep PRETTY; uname -r; ls -l /usr/bin/env /usr/bin/dd; readlink -f /usr/bin/env
bpftrace -lv tracepoint:syscalls:sys_enter_execve 2>&1 | head
cat > /tmp/selftest.bt <<'BT'
tracepoint:syscalls:sys_enter_execve { printf("EXEC pid=%d comm=%s file=[%s]\n", pid, comm, str(uptr(args.filename))); }
tracepoint:syscalls:sys_enter_execveat { printf("EXECAT pid=%d comm=%s\n", pid, comm); }
tracepoint:syscalls:sys_enter_openat /comm != "systemd" && comm != "bpftrace"/ { printf("OPEN pid=%d comm=%s path=[%s]\n", pid, comm, str(uptr(args.filename))); }
tracepoint:syscalls:sys_enter_openat2 { printf("OPEN2 pid=%d comm=%s\n", pid, comm); }
tracepoint:syscalls:sys_enter_open { printf("OPEN0 pid=%d comm=%s\n", pid, comm); }
BEGIN { printf("READY\n"); }
BT
bpftrace /tmp/selftest.bt > /tmp/selftest.out 2>&1 &
BP=$!
for i in $(seq 1 120); do grep -q READY /tmp/selftest.out && break; sleep 1; done
sleep 1
sleep 30 & SP=$!
echo "target=$SP shell=$$"
env -i LD_PRELOAD=/tmp/x.so A=1 /bin/true 2>/dev/null
dd if=/proc/$SP/mem of=/dev/null bs=1 count=0 2>/dev/null
python3 -c "open('/proc/$SP/mem','rb').close()"
kill $SP; sleep 2; kill $BP; sleep 1
grep -vE 'comm=(provjobd|hosted-compute|Runner|dotnet|node)' /tmp/selftest.out | cut -c1-200 | head -60
