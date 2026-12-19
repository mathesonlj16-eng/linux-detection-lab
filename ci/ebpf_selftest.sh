#!/usr/bin/env bash
# Quick check of what the eBPF probes see on this kernel. Run as root.
set -u
cd "$(dirname "$0")/.."
cat > /tmp/selftest.bt <<'BT'
tracepoint:syscalls:sys_enter_execve /comm == "env" || comm == "selftest-run"/ {
  printf("EXEC comm=%s file=%s argv1=%s env0=[%s] env0u=[%s] envp=%p\n", comm,
    str(uptr(args.filename)), str(uptr(uptr(args.argv)[1])), str(args.envp[0]), str(uptr(uptr(args.envp)[0])), args.envp);
}
tracepoint:syscalls:sys_enter_openat /comm == "python3" || comm == "dd" || comm == "cat"/ {
  printf("OPEN comm=%s path=[%s] raw=[%s]\n", comm, str(uptr(args.filename)), str(args.filename));
}
BEGIN { printf("READY\n"); }
BT
bpftrace /tmp/selftest.bt > /tmp/selftest.out 2>&1 &
BP=$!
for i in $(seq 1 120); do grep -q READY /tmp/selftest.out && break; sleep 1; done
sleep 1
sleep 30 & SP=$!
env -i LD_PRELOAD=/tmp/x.so A=1 /bin/true 2>/dev/null
env LD_PRELOAD=/tmp/x.so /bin/true 2>/dev/null
python3 -c "open('/proc/$SP/mem','rb').close()"
dd if=/proc/$SP/mem of=/dev/null bs=1 count=0 2>/dev/null
cat /proc/$SP/meminfo >/dev/null 2>&1
kill $SP; sleep 2; kill $BP; sleep 1
grep -E 'READY|EXEC|OPEN.*mem|ERROR|WARN' /tmp/selftest.out | cut -c1-300 | head -40
