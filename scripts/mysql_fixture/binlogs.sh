#!/usr/bin/env bash
# Build synthetic binlogs only. No host paths, ports or evidence are shared with either server.
set -euo pipefail
cd "$(dirname "$0")"
out=../../tests/data/mysql
for kind in mysql8 mariadb; do
  image=mysql:8.0
  [ "$kind" = mysql8 ] || image=mariadb:10.11
  docker run --rm --network none --entrypoint bash -i "$image" -ec '
    set -eu
    dir=/tmp/fixture
    mkdir "$dir"
    opts=(--no-defaults --user=mysql --datadir="$dir" --socket=/tmp/fixture.sock --pid-file=/tmp/db.pid)
    chown mysql "$dir"
    if [ "$1" = mysql8 ]; then
      mysqld --no-defaults --user=mysql --initialize-insecure --datadir="$dir" >&2
      server=mysqld client=mysql admin=mysqladmin
      opts+=(--gtid-mode=ON --enforce-gtid-consistency=ON --binlog-row-metadata=FULL)
    else
      mariadb-install-db --no-defaults --user=mysql --datadir="$dir" --auth-root-authentication-method=normal >&2
      server=mariadbd client=mariadb admin=mariadb-admin
    fi
    "$server" "${opts[@]}" --skip-networking --log-bin=binlog --server-id=17 --binlog-format=ROW \
      --binlog-row-image=FULL --binlog-checksum=CRC32 --log-error="$dir/server.err" >&2 &
    pid=$!
    for _ in {1..60}; do
      [ -S /tmp/fixture.sock ] && "$admin" -uroot -S /tmp/fixture.sock ping >&2 && break
      sleep 1
    done
    "$client" -uroot -S /tmp/fixture.sock --default-character-set=utf8mb4 >&2
    "$admin" -uroot -S /tmp/fixture.sock shutdown >&2
    wait "$pid"
    cat "$dir/binlog.000001"
  ' bash "$kind" < binlog.sql > "$out/$kind-bin.000001.tmp"
  mv "$out/$kind-bin.000001.tmp" "$out/$kind-bin.000001"
done
