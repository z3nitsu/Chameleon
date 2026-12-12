#!/bin/busybox sh
# SPDX-License-Identifier: GPL-3.0-or-later

[ "$$" -eq 1 ] || exit 2
PATH=/bin
LC_ALL=C
export PATH LC_ALL
IFS=$(printf ' \t')
umask 077

park() {
    exec /bin/busybox sleep 2147483647 0<&- 1>&- 2>&- 3>&-
}

[ "$#" -eq 0 ] && [ "$(/bin/busybox id -u 2>&-)" = 0 ] || park
[ "$(/bin/busybox uname -m 2>&-)" = x86_64 ] || park
root_mode=$(/bin/busybox stat -c '%u:%g:%a' / 2>&-) || park
case "$root_mode" in 0:0:755|0:0:1777) ;; *) park ;; esac
for directory in /proc /sys /dev /run /etc /etc/chameleon /fixture; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || park
    [ "$(/bin/busybox stat -c '%u:%g:%a' "$directory" 2>&-)" = 0:0:755 ] || park
done

# Private procfs must permit the fixture's fixed per-interface sysctl writes.
/bin/busybox mount -t proc -o nosuid,nodev,noexec proc /proc 0<&- 1>&- 2>&- || park
{
    IFS= read -r command_line || park
    remainder=
    if IFS= read -r remainder || [ -n "$remainder" ]; then
        park
    fi
} 2>&- </proc/cmdline || park
[ "${#command_line}" -le 4096 ] || park
case "$command_line" in
    *\"*|*\'*|*\\*) park ;;
esac
# The archive selects exactly one fixture. Boot arguments only confirm that selection.
frames=/fixture/qualify_link_guest.py
paired=/fixture/qualify_paired_link_guest.py
controls=/fixture/qualify_paired_controls.py
fixture=
for candidate in "$frames" "$paired" "$controls"; do
    [ ! -L "$candidate" ] || park
    [ -e "$candidate" ] || continue
    [ -z "$fixture" ] && [ -f "$candidate" ] || park
    fixture=$candidate
done
if [ "$fixture" = "$frames" ]; then
    required_marker=chameleon.link_qualification=1
    required_ipv6_disable=1
    prefix=CHAMELEON_LINK_QUALIFICATION_V4
elif [ "$fixture" = "$paired" ]; then
    required_marker=chameleon.paired_link_qualification=1
    required_ipv6_disable=0
    prefix=CHAMELEON_PAIRED_LINK_QUALIFICATION_V3
elif [ "$fixture" = "$controls" ]; then
    required_marker=chameleon.paired_link_qualification=2
    required_ipv6_disable=0
    prefix=CHAMELEON_PAIRED_LINK_QUALIFICATION_V4
else
    park
fi
marker=0
ipv6_disabled=0
set -f
for token in $command_line; do
    case "$token" in
        "$required_marker")
            [ "$marker" -eq 0 ] || park
            marker=1
            ;;
        ipv6.disable=1)
            [ "$ipv6_disabled" -eq 0 ] || park
            ipv6_disabled=1
            ;;
        --|chameleon.*|ipv6.disable|ipv6.disable=*) park ;;
    esac
done
set +f
[ "$marker" -eq 1 ] && [ "$ipv6_disabled" -eq "$required_ipv6_disable" ] || park

release=/etc/chameleon/paired-link-kernel.release
[ -f "$release" ] && [ ! -L "$release" ] || park
[ "$(/bin/busybox stat -c '%u:%g:%a' "$release" 2>&-)" = 0:0:444 ] || park
release_size=$(/bin/busybox stat -c '%s' "$release" 2>&-) || park
[ "$release_size" -ge 2 ] && [ "$release_size" -le 129 ] || park
IFS= read -r kernel_release 2>&- <"$release" || park
[ "$release_size" -eq "$((${#kernel_release} + 1))" ] || park
case "$kernel_release" in
    ''|[!0-9]*|*[!A-Za-z0-9._+-]*) park ;;
esac
[ "$(/bin/busybox uname -r 2>&-)" = "$kernel_release" ] || park

/bin/busybox mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys 0<&- 1>&- 2>&- || park
[ -d /sys/devices/virtual/net/lo ] || park
for entry in /sys/class/net/* /sys/class/net/.[!.]* /sys/class/net/..?*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    [ "$entry" = /sys/class/net/lo ] || park
done
IFS= read -r interface_type 2>&- </sys/devices/virtual/net/lo/type || park
IFS= read -r interface_index 2>&- </sys/devices/virtual/net/lo/ifindex || park
[ "$interface_type" = 772 ] && [ "$interface_index" = 1 ] || park

/bin/busybox mount -t devtmpfs -o nosuid,noexec devtmpfs /dev 0<&- 1>&- 2>&- || park
[ -c /dev/ttyS0 ] && [ ! -L /dev/ttyS0 ] && [ -c /dev/null ] && [ ! -L /dev/null ] || park
[ "$(/bin/busybox stat -c '%u:%t:%T' /dev/ttyS0 2>&-)" = 0:4:40 ] || park
[ "$(/bin/busybox stat -c '%u:%t:%T' /dev/null 2>&-)" = 0:1:3 ] || park
exec 3>/dev/ttyS0
exec </dev/null >/dev/null 2>&1

fail() {
    printf '%s FAIL BOOT_%s\n' "$prefix" "$1" >&3
    /bin/busybox poweroff -f 0<&- 1>&- 2>&- 3>&-
    park
}

if [ "$root_mode" = 0:0:1777 ]; then
    /bin/busybox chmod 0755 / 0<&- 1>&- 2>&- 3>&- || fail ROOT_MODE
fi
[ "$(/bin/busybox stat -c '%u:%g:%a' / 2>&-)" = 0:0:755 ] || fail ROOT_MODE
/bin/busybox mount -t tmpfs -o mode=0700,size=1m,nr_inodes=64,nosuid,nodev,noexec tmpfs /run 0<&- 1>&- 2>&- 3>&- || fail WORKSPACE

python=/usr/bin/python3.14
[ -f "$python" ] && [ ! -L "$python" ] && [ -x "$python" ] || fail RUNTIME
[ "$(/bin/busybox stat -c '%u:%g:%a' "$python" 2>&-)" = 0:0:755 ] || fail RUNTIME
[ -f "$fixture" ] && [ ! -L "$fixture" ] || fail RUNTIME
[ "$(/bin/busybox stat -c '%u:%g:%a' "$fixture" 2>&-)" = 0:0:444 ] || fail RUNTIME

modules=/etc/chameleon/paired-link-modules
[ -d "$modules" ] && [ ! -L "$modules" ] || fail MODULE_LAYOUT
[ "$(/bin/busybox stat -c '%u:%g:%a' "$modules" 2>&-)" = 0:0:755 ] || fail MODULE_LAYOUT
for module in "$modules"/* "$modules"/.[!.]* "$modules"/..?*; do
    [ -e "$module" ] || [ -L "$module" ] || continue
    case "${module##*/}" in
        llc.ko|stp.ko|bridge.ko|tun.ko|nfnetlink.ko|libcrc32c.ko|nf_tables.ko|nft_meta_bridge.ko|nfnetlink_hook.ko) ;;
        *) fail MODULE_LAYOUT ;;
    esac
    [ -f "$module" ] && [ ! -L "$module" ] && [ -s "$module" ] || fail MODULE_LAYOUT
    [ "$(/bin/busybox stat -c '%u:%g:%a' "$module" 2>&-)" = 0:0:444 ] || fail MODULE_LAYOUT
done
for name in llc stp bridge tun nfnetlink libcrc32c nf_tables nft_meta_bridge nfnetlink_hook; do
    module="$modules/$name.ko"
    if [ -f "$module" ]; then
        /bin/busybox insmod "$module" 0<&- 1>&- 2>&- 3>&- || fail MODULE_LOAD
    fi
done

cd / || fail RUNTIME
exec /bin/busybox env -i "$python" -I -S -B "$fixture" >&3 3>&-
