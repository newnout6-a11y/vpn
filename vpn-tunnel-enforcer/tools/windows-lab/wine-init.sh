#!/bin/busybox sh
# INITRAMFS PID 1 ONLY. No writable host paths, disks or virtual NICs.
[ "$$" = 1 ] && [ -f /vpn-wine-guest ] || exit 90
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
exec >/dev/console 2>&1 </dev/null
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs -o mode=1777,size=256m tmpfs /tmp
mount -t tmpfs -o size=1100m,uid=1000,gid=1000,mode=0700 tmpfs /home/lab
hostname vpnte-lab
ip link set lo up
echo "LAB_NETWORK_BEFORE=$(ls /sys/class/net)"
if [ "$(ls /sys/class/net)" = lo ]; then
    su -s /bin/sh lab -c 'exec /bin/sh /cases'
    rc=$?
else
    rc=91
fi
echo "LAB_NETWORK_AFTER=$(ls /sys/class/net)"
echo "LAB_EXIT=$rc"
poweroff -f
