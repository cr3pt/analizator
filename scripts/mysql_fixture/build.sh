#!/usr/bin/env bash
# FILE: scripts/mysql_fixture/build.sh
# Test data for the MySQL/MariaDB preview (T-061): runs fixture.sql on a throwaway server and
# packs the database directory. Needs mysqld (Ubuntu: mysql-server-core-8.0) or
# MariaDB unpacked from .deb (MARIADB_ROOT=<dir with usr/sbin/mariadbd>, LD_LIBRARY_PATH set).
# Usage: build.sh mysql8|mariadb OUT.tar.gz
set -euo pipefail
kind=$1 out=$(realpath -m "$2")
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'mysqladmin -uroot -S "$work/s" shutdown >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
if [ "$kind" = mysql8 ]; then
  mysqld --no-defaults --initialize-insecure --datadir="$work/data" --user="$(whoami)" >/dev/null 2>&1
  mysqld --no-defaults --datadir="$work/data" --socket="$work/s" --skip-networking --user="$(whoami)" \
    --secure-file-priv="$work" --log-bin=binlog --server-id=1 --binlog-format=ROW --binlog-row-image=FULL >"$work/log" 2>&1 &
else
  R=${MARIADB_ROOT:?set MARIADB_ROOT}
  "$R/usr/bin/mariadb-install-db" --no-defaults --basedir="$R/usr" --datadir="$work/data" --user="$(whoami)" \
    --auth-root-authentication-method=normal >/dev/null 2>&1
  "$R/usr/sbin/mariadbd" --no-defaults --basedir="$R/usr" --datadir="$work/data" --socket="$work/s" \
    --skip-networking --user="$(whoami)" --log-bin=mbin --server-id=2 --binlog-format=ROW --binlog-row-image=FULL --lc-messages-dir="$R/usr/share/mariadb" \
    >"$work/log" 2>&1 &
fi
for _ in $(seq 60); do mysql -uroot -S "$work/s" -e 'select 1' >/dev/null 2>&1 && break; sleep 1; done
mysql -uroot -S "$work/s" --default-character-set=utf8mb4 <"$here/fixture.sql"
mysql -uroot -S "$work/s" -e 'SET GLOBAL innodb_fast_shutdown=0'
mysqladmin -uroot -S "$work/s" shutdown
for _ in $(seq 60); do [ -S "$work/s" ] || break; sleep 1; done
cd "$work/data"
if [ "$kind" = mysql8 ]; then logs=(binlog.[0-9]*); else logs=(mbin.[0-9]*); fi
tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out" shop "${logs[@]}"
ls -l "$out"
