#!/usr/bin/env bash
# Run a command from this project inside a throwaway QEMU virtual machine with
# its own kernel. Use it when the machine you are on does not allow bpf(), or
# to keep XDP experiments away from your real network.
#
#   scripts/vm-test.sh 'make test-root e2e'
#
# The guest sees this machine's files read-only (writes go to RAM and vanish)
# and has no network card. Without /dev/kvm it is emulated, so it is slow and
# its timings mean nothing.
#
# Needs: qemu-system-x86, busybox-static, cpio, zstd and an Ubuntu kernel:
#   mkdir -p /var/tmp/bastion-vm && cd /var/tmp/bastion-vm
#   V=$(apt-cache depends linux-image-virtual | awk '/Depends: linux-image-[0-9]/{print $2; exit}')
#   V=${V#linux-image-}
#   apt-get download linux-image-$V linux-modules-$V
#   for d in *.deb; do dpkg -x "$d" root; done
set -euo pipefail

project=$(cd "$(dirname "$0")/.." && pwd)
kdir=${KERNEL_DIR:-/var/tmp/bastion-vm/root}
cmd=${1:?usage: vm-test.sh 'command'}

vmlinuz=$(ls "$kdir"/boot/vmlinuz-* | head -1)
version=${vmlinuz##*vmlinuz-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work"/ramfs/{bin,mod,proc,sys,dev,host,ov,newroot}
cp "$(command -v busybox)" "$work/ramfs/bin/busybox"

depmod -b "$kdir" "$version" 2>/dev/null
# Modules in dependency order, decompressed, numbered for insmod.
n=100
for m in virtio_pci 9pnet_virtio 9p overlay veth nfnetlink nf_tables; do
	modprobe -d "$kdir" -S "$version" --show-depends "$m" | awk '$1=="insmod"{print $2}'
done | awk '!seen[$0]++' | while read -r path; do
	n=$((n + 1))
	name=$(basename "$path" .zst)
	zstd -q -d -f "$path" -o "$work/ramfs/mod/$n-$name" 2>/dev/null || cp "$path" "$work/ramfs/mod/$n-$name"
done

printf '%s\n' "$cmd" >"$work/ramfs/cmd"
printf '%s\n' "$project" >"$work/ramfs/project"

cat >"$work/ramfs/init" <<'INIT'
#!/bin/busybox sh
b=/bin/busybox
$b mount -t proc none /proc
$b mount -t sysfs none /sys
$b mount -t devtmpfs none /dev
for m in /mod/*; do $b insmod "$m"; done
$b mount -t 9p -o trans=virtio,version=9p2000.L,ro,msize=262144,cache=loose hostroot /host
$b mount -t tmpfs -o size=75% none /ov
$b mkdir /ov/upper /ov/work
$b mount -t overlay -o lowerdir=/host,upperdir=/ov/upper,workdir=/ov/work none /newroot
$b mount -t proc none /newroot/proc
$b mount -t sysfs none /newroot/sys
$b mount -t devtmpfs none /newroot/dev
$b mkdir -p /newroot/dev/pts /newroot/dev/shm
$b mount -t devpts none /newroot/dev/pts
$b ln -s /proc/self/fd /newroot/dev/fd
$b ln -s /proc/self/fd/0 /newroot/dev/stdin
$b ln -s /proc/self/fd/1 /newroot/dev/stdout
$b ln -s /proc/self/fd/2 /newroot/dev/stderr
$b mount -t tmpfs none /newroot/dev/shm
$b mount -t tmpfs none /newroot/tmp
$b mount -t tmpfs none /newroot/run
$b mount -t bpf none /newroot/sys/fs/bpf
$b cp /cmd /newroot/tmp/vm-cmd
dir=$($b cat /project)
$b chroot /newroot /usr/bin/env -i HOME=/root \
	PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
	GOPATH=/tmp/gopath GOCACHE=/tmp/gocache GOFLAGS=-p=2 GOTOOLCHAIN=local \
	/bin/bash -c "ip link set lo up; cd '$dir' && uname -r && bash /tmp/vm-cmd"
echo "VM-EXIT-STATUS=$?"
$b poweroff -f
INIT
chmod +x "$work/ramfs/init"
(cd "$work/ramfs" && find . | cpio -o -H newc --quiet | gzip -1) >"$work/initrd.gz"

accel=()
[ -w /dev/kvm ] && accel=(-enable-kvm -cpu host) || accel=(-cpu max)
timeout "${VM_TIMEOUT:-1800}" qemu-system-x86_64 "${accel[@]}" -m "${VM_MEM:-1536}" -smp 2 \
	-kernel "$vmlinuz" -initrd "$work/initrd.gz" \
	-append "console=ttyS0 quiet panic=-1" -no-reboot -nographic -nic none \
	-virtfs local,path=/,mount_tag=hostroot,security_model=none,readonly=on,multidevs=remap \
	</dev/null | tee "$work/console.log"
grep -q '^VM-EXIT-STATUS=0' "$work/console.log"
