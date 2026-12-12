# Called by the synthetic user in the diskless guest, not on the host.
set -eu
[ -f /vpn-wine-guest ] && [ "$(id -u)" = 1000 ] || exit 92
export HOME=/home/lab USER=lab LOGNAME=lab LANG=C LC_ALL=C PATH=/bin:/usr/bin
export WINEARCH=win64 WINEPREFIX=/home/lab/prefix WINEDEBUG=-all,err+module
export WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=d'
unset TMPDIR
cd /lab
echo "LAB_UID=$(id -u)"
mkdir -p "$WINEPREFIX/drive_c/windows/system32"
cp zlib1.dll "$WINEPREFIX/drive_c/windows/system32/"
wine=/usr/lib/x86_64-linux-gnu/wine/wine
"$wine" --version
timeout 240 "$wine" cmd.exe /c ver >/tmp/boot
echo LAB_READY
failed=0
run() {
    label=$1
    shift
    echo "LAB_BEGIN=$label"
    stats=/sys/class/net/lo/statistics
    before=$(cat "$stats/rx_packets")
    rc=0
    timeout 170 "$wine" "/lab/$label.exe" --exact --color=never --show-output --test-threads=1 "$@" >/tmp/report 2>&1 || rc=$?
    cat /tmp/report
    after=$(cat "$stats/rx_packets")
    echo "LAB_RX=$label/$((after-before))"
    echo "LAB_DONE=$label/$rc"
    if [ "$rc" -ne 0 ]; then failed=1; fi
}

# This route cannot accept arbitrary product arguments or activate the service.
version_only() {
    echo LAB_VERSION_BEGIN
    rc=0
    timeout 90 "$wine" /lab/vpn-tunnel-enforcer.exe --version >/tmp/version 2>/tmp/errors || rc=$?
    cat /tmp/version
    if [ -s /tmp/errors ]; then
        cat /tmp/errors
        rc=1
    fi
    echo "LAB_VERSION_DONE=$rc"
    if [ "$rc" -ne 0 ]; then failed=1; fi
}
