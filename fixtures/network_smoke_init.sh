#!/bin/busybox sh
# SPDX-License-Identifier: GPL-3.0-or-later

[ "$$" -eq 1 ] && [ "$#" -eq 0 ] || exit 1
PATH=/bin
LC_ALL=C
export PATH LC_ALL
IFS=$(printf ' \t')
umask 077

[ -d /proc ] && [ ! -L /proc ] || exit 1
if ! [ -r /proc/cmdline ]; then
    /bin/busybox mount -t proc -o ro,nosuid,nodev,noexec proc /proc 0<&- 1>&- 2>&- || exit 1
fi
IFS= read -r command_line 2>&- </proc/cmdline || exit 1
case "$command_line" in
    *\"*|*\'*|*\\*) exit 1 ;;
esac

profile=
init_args=no
set -f
for token in $command_line; do
    case "$token" in
        --) init_args=yes ;;
        chameleon.analysis=zero-nic-v1|chameleon.analysis=paired-v1|chameleon.analysis=scoped-routes-v1|chameleon.analysis=scoped-udp-v1|chameleon.analysis=scoped-dns-v1|chameleon.analysis=scoped-isolation-v1)
            [ "$init_args" = no ] && [ -z "$profile" ] || exit 1
            profile=${token#chameleon.analysis=}
            ;;
        chameleon.analysis|chameleon.analysis=*|chameleon.simulator|chameleon.simulator=*) exit 1 ;;
    esac
done
set +f
[ -n "$profile" ] && [ "$(/bin/busybox id -u 2>&-)" = 0 ] || exit 1
console_open=no
stage=layout

fail() {
    if [ "$console_open" = yes ]; then
        case "$profile" in
            scoped-routes-v1|scoped-udp-v1|scoped-dns-v1|scoped-isolation-v1) printf 'CHAMELEON_SCOPED_PROBE BOOT_FAILURE %s\n' "$stage" >&3 ;;
        esac
    fi
    /bin/busybox poweroff -f 0<&- 1>&- 2>&-
    exec /bin/busybox sleep 2147483647 0<&- 1>&- 2>&-
}

for directory in / /proc /sys /dev /tmp; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || fail
    [ "$(/bin/busybox stat -c '%u:%g' "$directory" 2>&-)" = 0:0 ] || fail
done

/bin/busybox mount -t devtmpfs -o nosuid,noexec devtmpfs /dev 0<&- 1>&- 2>&- || fail
[ -c /dev/ttyS0 ] && [ -c /dev/null ] || fail
exec 3>/dev/ttyS0
console_open=yes
exec </dev/null >/dev/null 2>&1
stage=interface-inventory
/bin/busybox mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys || fail
[ -d /sys/class/net/lo ] || fail
interfaces=lo
if [ "$profile" != zero-nic-v1 ]; then
    [ -d /sys/class/net/eth0 ] || fail
    interfaces='lo eth0'
fi
for entry in /sys/class/net/* /sys/class/net/.[!.]* /sys/class/net/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    case "$entry" in
        /sys/class/net/lo) ;;
        /sys/class/net/eth0) [ "$profile" != zero-nic-v1 ] || fail ;;
        *) fail ;;
    esac
done

stage=network-controls
/bin/busybox mount -t proc -o remount,rw,nosuid,nodev,noexec proc /proc || fail
printf '%s\n' 0 >/proc/sys/net/ipv4/ip_forward || fail
printf '%s\n' 1024 >/proc/sys/net/ipv4/ip_unprivileged_port_start || fail
for scope in all default $interfaces; do
    for control in forwarding proxy_arp proxy_arp_pvlan; do
        printf '%s\n' 0 >"/proc/sys/net/ipv4/conf/$scope/$control" || fail
    done
done
for interface in $interfaces; do
    printf '%s\n' 1 >"/proc/sys/net/ipv6/conf/$interface/disable_ipv6" || fail
done
/bin/busybox mount -t proc -o remount,ro,nosuid,nodev,noexec proc /proc || fail

stage=runtime
/bin/busybox chmod 0755 / || fail
/bin/busybox mount -t tmpfs -o size=4m,nr_inodes=1024,mode=1777,nosuid,nodev,noexec tmpfs /tmp || fail
cd / || fail
[ -f /usr/bin/python3.14 ] && [ ! -L /usr/bin/python3.14 ] && [ -x /usr/bin/python3.14 ] || fail
module=chameleon.network_smoke_init
case "$profile" in
    scoped-routes-v1|scoped-udp-v1|scoped-dns-v1|scoped-isolation-v1) module=chameleon.scoped_route_probe_init ;;
esac
exec /bin/busybox env -i /usr/bin/python3.14 -I -S -B -m "$module" >&3 3>&-
