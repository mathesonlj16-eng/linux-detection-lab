#!/bin/bash
# Benign baseline: ordinary admin and developer work, run in its own audit
# session. Any rule that fires here is a false positive. Several steps are
# chosen on purpose because they look like an attack technique on the surface
# (decoding base64, copying with preserved timestamps, archiving a folder,
# reading account files through a library call).
set -u
WORK=/tmp/lab-baseline
rm -rf "$WORK"; mkdir -p "$WORK/project/src" && cd "$WORK"

# a developer checks out and builds a small project
git init -q project && cd project
printf 'print("hello")\n' > src/app.py
printf '#!/bin/sh\npython3 src/app.py\n' > run.sh
chmod 755 run.sh                       # normal executable bit, not setuid
./run.sh >/dev/null
git add -A && git -c user.email=dev@example.invalid -c user.name=dev commit -qm init
python3 -m py_compile src/app.py
cd "$WORK"

# routine health checks an admin runs every day
uname -r >/dev/null
uptime >/dev/null
df -h >/dev/null
free -m >/dev/null
ps aux | grep -c python >/dev/null
ss -tln >/dev/null
id >/dev/null
getent passwd root >/dev/null          # account lookup through NSS, not cat /etc/passwd
crontab -l >/dev/null 2>&1 || true     # reading, not changing, the crontab
curl -s -o /dev/null http://127.0.0.1:8765/health
ls -la /etc/cron.d >/dev/null

# config management style work
echo 'aGVsbG8gZnJvbSBhIGNvbmZpZyBzZWNyZXQK' | base64 -d > "$WORK/decoded.txt"   # decoding a k8s-style secret
cp -p "$WORK/project/run.sh" "$WORK/run.sh.bak"                                # preserves timestamps (utimensat with explicit times)
tar -czf "$WORK/project-backup.tgz" -C "$WORK" project                         # backing up a folder
sha256sum "$WORK/project-backup.tgz" >/dev/null
find "$WORK" -name '*.py' >/dev/null
mkdir -p "$WORK/.cache" && echo cache > "$WORK/.cache/item"                    # tools create dot-directories all the time
rm -f "$WORK/decoded.txt"
python3 -c "import pwd; pwd.getpwnam('root')"                                  # reads /etc/passwd through libc
sleep 1
cd / && rm -rf "$WORK"
exit 0
