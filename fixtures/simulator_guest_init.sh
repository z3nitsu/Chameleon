#!/bin/busybox sh
# SPDX-License-Identifier: GPL-3.0-or-later

# The host independently admits the reviewed probe or paired simulator VM
# and owns its shutdown deadline.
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
peer=/etc/chameleon/simulator-peer.v1.json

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
        chameleon.simulator=probe-v1|chameleon.simulator=paired-v1)
            [ "$seen" -eq 0 ] || exit 1
            seen=1
            profile=${token#chameleon.simulator=}
            ;;
        chameleon.simulator|chameleon.simulator=*) exit 1 ;;
    esac
done
set +f
[ "$seen" -eq 1 ] || exit 1
case "$profile" in
    probe-v1)
        [ ! -e "$peer" ] && [ ! -L "$peer" ] || exit 1
        interfaces=lo
        ;;
    paired-v1)
        [ -f "$peer" ] && [ ! -L "$peer" ] || exit 1
        interfaces='lo eth0'
        ;;
esac

fail() {
    /bin/busybox poweroff -f 0<&- 1>&- 2>&-
    exec /bin/busybox sleep 2147483647 0<&- 1>&- 2>&-
}

check_guest_interfaces() {
    [ -r "$sys/class/net" ] && [ -x "$sys/class/net" ] || return 1
    for entry in "$sys"/class/net/* "$sys"/class/net/.[!.]* "$sys"/class/net/..?*; do
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        case "$entry" in
            "$sys/class/net/lo") ;;
            "$sys/class/net/eth0") [ "$profile" = paired-v1 ] || return 1 ;;
            *) return 1 ;;
        esac
    done
    for interface in $interfaces; do
        IFS= read -r kind <"$sys/class/net/$interface/type" || return 1
        case "$interface:$kind" in
            lo:772|eth0:1) ;;
            *) return 1 ;;
        esac
    done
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
check_guest_interfaces || fail

# Retain native IPv6 socket tables while disabling IPv6 on the enrolled links.
/bin/busybox mount -t proc -o remount,rw,nosuid,nodev,noexec proc "$proc" || fail
if [ "$profile" = paired-v1 ]; then
    printf '%s\n' 0 >"$proc/sys/net/ipv4/ip_forward" || fail
    printf '%s\n' pfifo_fast >"$proc/sys/net/core/default_qdisc" || fail
    for scope in all default $interfaces; do
        for control in forwarding proxy_arp proxy_arp_pvlan; do
            printf '%s\n' 0 >"$proc/sys/net/ipv4/conf/$scope/$control" || fail
        done
    done
fi
for interface in $interfaces; do
    printf '%s\n' 1 >"$proc/sys/net/ipv6/conf/$interface/disable_ipv6" || fail
done
printf '%s\n' 53 >"$proc/sys/net/ipv4/ip_unprivileged_port_start" || fail
/bin/busybox mount -t proc -o remount,ro,nosuid,nodev,noexec proc "$proc" || fail
for table in tcp tcp6 udp udp6; do
    [ -r "$proc/net/$table" ] || fail
done
# Integer sysctls can return EOF on a second read, even after a short first read.
for interface in $interfaces; do
    ipv6_disabled=$(/bin/busybox cat "$proc/sys/net/ipv6/conf/$interface/disable_ipv6") || fail
    [ "$ipv6_disabled" = 1 ] || fail
done
port_floor=$(/bin/busybox cat "$proc/sys/net/ipv4/ip_unprivileged_port_start") || fail
[ "$port_floor" = 53 ] || fail

check_guest_interfaces || fail
if [ "$profile" = probe-v1 ]; then
    /bin/busybox ip link set dev lo up || fail
    /bin/busybox ip -4 addr add 192.0.2.2/32 dev lo || fail
    check_guest_interfaces || fail
fi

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
