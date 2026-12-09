#!/bin/busybox sh
# SPDX-License-Identifier: GPL-3.0-or-later

# This init is for the zero-NIC simulator provider probe image only. The
# host independently admits the reviewed VM and owns its shutdown deadline.
[ "$$" -eq 1 ] && [ "$#" -eq 0 ] || exit 1
PATH=/bin
LC_ALL=C
export PATH LC_ALL
IFS=$(printf ' \t')
umask 077

proc=/proc
sys=/sys
dev=/dev
run=/run
state=/run/chameleon
workspace=/run/chameleon/simulator
python=/usr/bin/python3.14

# A freshly booted initramfs needs a read-only proc mount to read the marker.
# Leave an unrecognized boot alone and never request poweroff on that path.
[ -d "$proc" ] && [ ! -L "$proc" ] || exit 1
if ! [ -r "$proc/cmdline" ]; then
    /bin/busybox mount -t proc -o ro,nosuid,nodev,noexec proc "$proc" 0<&- 1>&- 2>&- || exit 1
fi
IFS= read -r command_line 2>&- <"$proc/cmdline" || exit 1
# This profile uses an unquoted kernel command line. Refuse quoting or escapes
# before splitting so text inside another option cannot become our marker.
case "$command_line" in
    *\"*|*\'*|*\\*) exit 1 ;;
esac
seen=0
set -f
for token in $command_line; do
    case "$token" in
        --) break ;;
        chameleon.simulator=probe-v1)
            [ "$seen" -eq 0 ] || exit 1
            seen=1
            ;;
        chameleon.simulator|chameleon.simulator=*) exit 1 ;;
    esac
done
set +f
[ "$seen" -eq 1 ] || exit 1

fail() {
    /bin/busybox poweroff -f 0<&- 1>&- 2>&-
    exec /bin/busybox sleep 2147483647 0<&- 1>&- 2>&-
}

only_loopback() {
    [ -r "$sys/class/net" ] && [ -x "$sys/class/net" ] || return 1
    found=0
    for entry in "$sys"/class/net/* "$sys"/class/net/.[!.]* "$sys"/class/net/..?*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        [ "$entry" = "$sys/class/net/lo" ] && [ -d "$entry" ] || return 1
        found=1
    done
    [ "$found" -eq 1 ] && IFS= read -r kind <"$sys/class/net/lo/type" && [ "$kind" = 772 ]
}

# The immutable image stages these root-owned directories. Mount runtime
# filesystems before opening anything the supervisor will write.
for directory in / "$proc" "$sys" "$dev" "$run" "$state"; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || fail
    [ "$(/bin/busybox stat -c '%u:%g' "$directory" 2>&-)" = 0:0 ] || fail
done
[ "$(/bin/busybox id -u 2>&-)" = 0 ] || fail
/bin/busybox mount -t devtmpfs -o nosuid,noexec devtmpfs "$dev" 0<&- 1>&- 2>&- || fail
[ -c "$dev/null" ] && [ -c "$dev/ttyS0" ] || fail
exec <"$dev/null" >"$dev/null" 2>&1

/bin/busybox mount -t sysfs -o ro,nosuid,nodev,noexec sysfs "$sys" || fail
only_loopback || fail

# Keep IPv6 proc observation available. Disable IPv6 on the sole interface
# instead of disabling the protocol module at boot.
/bin/busybox mount -t proc -o remount,rw,nosuid,nodev,noexec proc "$proc" || fail
printf '%s\n' 1 >"$proc/sys/net/ipv6/conf/lo/disable_ipv6" || fail
printf '%s\n' 53 >"$proc/sys/net/ipv4/ip_unprivileged_port_start" || fail
/bin/busybox mount -t proc -o remount,ro,nosuid,nodev,noexec proc "$proc" || fail
for table in tcp tcp6 udp udp6; do
    [ -r "$proc/net/$table" ] || fail
done
IFS= read -r ipv6_disabled <"$proc/sys/net/ipv6/conf/lo/disable_ipv6" && [ "$ipv6_disabled" = 1 ] || fail
IFS= read -r port_floor <"$proc/sys/net/ipv4/ip_unprivileged_port_start" && [ "$port_floor" = 53 ] || fail

only_loopback || fail
/bin/busybox ip link set dev lo up || fail
/bin/busybox ip -4 addr add 192.0.2.2/32 dev lo || fail
only_loopback || fail

/bin/busybox chmod 0755 / "$run" || fail
/bin/busybox mount -t tmpfs -o size=20m,nr_inodes=256,mode=0755,nosuid,nodev,noexec tmpfs "$state" || fail
/bin/busybox mkdir -m 0700 "$workspace" || fail
/bin/busybox chown 10000:10000 "$workspace" || fail
[ "$(/bin/busybox stat -c '%u:%g:%a' "$workspace")" = 10000:10000:700 ] || fail
[ ! -e "$dev/stdout" ] && [ ! -L "$dev/stdout" ] || fail
/bin/busybox ln -s /proc/self/fd/1 "$dev/stdout" || fail

[ -f "$python" ] && [ ! -L "$python" ] && [ -x "$python" ] || fail
cd / || fail
exec /bin/busybox env -i "$python" -I -S -B -m chameleon.simulator_init
