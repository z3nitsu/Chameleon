#!/bin/busybox sh
# SPDX-License-Identifier: GPL-3.0-or-later

# The supervisor is admitted only after the host independently verifies the guest.
[ "$$" -eq 1 ] || exit 1
PATH=/bin
export PATH
umask 077

if ! /bin/busybox mount -t devtmpfs -o nosuid,noexec devtmpfs /dev 0<&- 1>&- 2>&- ||
    ! [ -c /dev/console ] || ! [ -c /dev/null ]; then
    /bin/busybox poweroff -f 0<&- 1>&- 2>&-
    exit 1
fi
exec 3>/dev/console
exec </dev/null >/dev/null 2>&1

poweroff() {
    printf '%s\n' 'CHAMELEON_BLACKOUT_SMOKE_INIT_V1 POWEROFF' >&3
    /bin/busybox poweroff -f
    printf '%s\n' 'CHAMELEON_BLACKOUT_SMOKE_INIT_V1 POWEROFF_FAILED' >&3
    exit 1
}

printf '%s\n' 'CHAMELEON_BLACKOUT_SMOKE_INIT_V1 START' >&3
result=INDETERMINATE
if /bin/busybox mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys &&
    [ -r /sys/class/net ] && [ -x /sys/class/net ]; then
    if [ -d /sys/class/net/lo ]; then
        result=LOOPBACK_ONLY
    fi
    for interface in /sys/class/net/* /sys/class/net/.[!.]* /sys/class/net/..?*; do
        if [ "$interface" != /sys/class/net/lo ] && { [ -e "$interface" ] || [ -L "$interface" ]; }; then
            result=UNEXPECTED_INTERFACE
            break
        fi
    done
fi
printf 'CHAMELEON_BLACKOUT_SMOKE_INIT_V1 RESULT %s\n' "$result" >&3
[ "$result" = LOOPBACK_ONLY ] || poweroff

# Linux can mount its temporary root with the tmpfs default sticky permissions.
if ! /bin/busybox chmod 0755 / ||
    ! /bin/busybox mount -t proc -o ro,nosuid,nodev,noexec proc /proc ||
    ! /bin/busybox mount -t tmpfs -o size=4m,nr_inodes=1024,mode=1777,nosuid,nodev,noexec tmpfs /tmp; then
    printf '%s\n' 'CHAMELEON_BLACKOUT_SMOKE_INIT_V1 SETUP_FAILED' >&3
    poweroff
fi

/bin/busybox env -i /usr/bin/python3.14 -I -S -B /fixture/blackout_smoke_supervisor.py >&3 3>&-
supervisor_status=$?
printf 'CHAMELEON_BLACKOUT_SMOKE_INIT_V1 SUPERVISOR_EXIT %s\n' "$supervisor_status" >&3
poweroff
