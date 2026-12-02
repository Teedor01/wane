#!/bin/sh
# Builds the local Docker base image `wane-base:local` from THIS machine's Python 3.12 (Docker Hub was unreachable in the
# development sandbox, so python:3.12-slim could not be pulled). The Dockerfiles take ARG BASE_IMAGE (default python:3.12-slim).
# NOTE: reconstructed from the commands that were run interactively; it has not been re-run as a script.
set -e
R=/tmp/minroot; rm -rf $R; mkdir -p $R/usr/bin $R/usr/lib $R/usr/lib64 $R/etc $R/tmp $R/opt/deps $R/app $R/proc $R/dev $R/sys
ln -s usr/bin $R/bin; ln -s usr/lib $R/lib; ln -s usr/lib64 $R/lib64
PYBIN=$(readlink -f /usr/bin/python3)
copylibs() { ldd "$1" 2>/dev/null | awk '/=>/ {print $3} /ld-linux/ {print $1}' | grep '^/' | while read l; do real=$(readlink -f "$l"); d=$R$(dirname "$real"); mkdir -p "$d"; cp --update=none "$real" "$d/"; link=$R$l; mkdir -p "$(dirname "$link")"; [ -e "$link" ] || ln -s "$real" "$link" 2>/dev/null || true; done; }
cp $PYBIN $R/usr/bin/python3.12; ln -sf python3.12 $R/usr/bin/python3; cp /usr/bin/dash $R/usr/bin/dash; ln -sf dash $R/usr/bin/sh
copylibs $PYBIN; copylibs /usr/bin/dash
cp --update=none "$(readlink -f /lib64/ld-linux-x86-64.so.2)" $R/usr/lib64/ld-linux-x86-64.so.2
cp -a /usr/lib/python3.12 $R/usr/lib/python3.12
rm -rf $R/usr/lib/python3.12/test $R/usr/lib/python3.12/tests $R/usr/lib/python3.12/idlelib $R/usr/lib/python3.12/tkinter $R/usr/lib/python3.12/ensurepip
for so in $R/usr/lib/python3.12/lib-dynload/*.so; do copylibs "$so"; done
.venv/bin/pip install -q --target $R/opt/deps cryptography PyJWT
for so in $(find $R/opt/deps -name '*.so*'); do copylibs "$so"; done
printf 'root:x:0:0:root:/root:/bin/sh\nwane:x:10001:10001:wane:/nonexistent:/bin/sh\nagent:x:10002:10002:agent:/nonexistent:/bin/sh\n' > $R/etc/passwd
printf 'root:x:0:\nwane:x:10001:\nagent:x:10002:\n' > $R/etc/group
# the Docker daemon must be started detached in this sandbox:  setsid nohup dockerd --host=unix:///var/run/docker.sock >/tmp/dockerd.log 2>&1 < /dev/null &
tar -C $R -c . | docker import --change 'ENV PYTHONPATH=/opt/deps' --change 'ENV PATH=/usr/bin' - wane-base:local
