#!/bin/bash
# Put the fork's agent, its policy and what the agent needs to mount NFS over
# TLS into the guest image of the release this branch is based on. Run as root
# in the image of the Dockerfile next to it.
#
#   guest-image.sh <image of the release> <kata-agent> <policy> <tlshd> <new image>
#
# <tlshd> is the directory that Dockerfile.tlshd makes.
#
# The root file system is erofs and cannot be changed in place: it is unpacked
# and packed again with the options of osbuilder's image_builder.sh. The
# second partition, with the hashes for dm-verity, is left out; the image is
# for configurations without kernel_verity_params.
set -euo pipefail
image=$1 agent=$2 policy=$3 tlshd=$4 new=$5
# Where image_builder.sh puts the first partition, in sectors.
start=6144
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

dd if="$image" of="$work/p1" bs=512 skip=$start status=none
fsck.erofs --extract="$work/root" --preserve "$work/p1" >/dev/null

test -x "$work/root/usr/bin/kata-agent"
test "$(readlink "$work/root/etc/kata-opa/default-policy.rego")" = allow-all.rego
install -m 0755 "$agent" "$work/root/usr/bin/kata-agent"
install -m 0644 "$policy" "$work/root/etc/kata-opa/allow-all.rego"
chroot "$work/root" /usr/bin/kata-agent --version

# The agent starts it, there is no service. The libraries that the image has
# already stay as they are.
install -m 0755 "$tlshd/tlshd" "$work/root/usr/sbin/tlshd"
for lib in "$tlshd"/lib/*; do
	to=$work/root/usr/lib/x86_64-linux-gnu/${lib##*/}
	[ -e "$to" ] || install -m 0644 "$lib" "$to"
done
chroot "$work/root" /usr/sbin/tlshd --version

# How many tasks a container may have is for its memory to say, as on a node
# without a virtual machine, and not for the guest. Three things stood in the
# way, each a share of the number of tasks the kernel allows, which it sets by
# the memory of the guest (4526 in a guest of 608 MiB):
# - systemd gives a unit 15% of it, and a container whose cgroup systemd keeps
#   (a cgroup path of the form slice:prefix:name) is such a unit: 678 tasks;
# - a user's processes are limited to half of it, from init through the agent
#   down to every container: a program that wants 4096 (Elasticsearch) refused
#   to start;
# - the number itself. What the kernel is told here is its number of process
#   IDs, above what it works out for a guest of less than 512 GiB.
# A container that makes tasks without end now runs its guest out of memory,
# and the guest may go down with all the containers of the pod.
test -f "$work/root/usr/lib/systemd/system/kata-agent.service"
test -d "$work/root/etc/sysctl.d"
install -d -m 0755 "$work/root/etc/systemd/system.conf.d" \
	"$work/root/etc/systemd/system/kata-agent.service.d"
printf '[Manager]\nDefaultTasksMax=infinity\n' >"$work/root/etc/systemd/system.conf.d/50-kata-tasks.conf"
printf '[Service]\nLimitNPROC=infinity\nTasksMax=infinity\n' >"$work/root/etc/systemd/system/kata-agent.service.d/50-kata-tasks.conf"
printf 'kernel.threads-max = 4194304\n' >"$work/root/etc/sysctl.d/50-kata-tasks.conf"
chmod 0644 "$work/root/etc/systemd/system.conf.d/50-kata-tasks.conf" \
	"$work/root/etc/systemd/system/kata-agent.service.d/50-kata-tasks.conf" \
	"$work/root/etc/sysctl.d/50-kata-tasks.conf"
grep -qx 'DefaultTasksMax=infinity' "$work/root/etc/systemd/system.conf.d/50-kata-tasks.conf"
grep -qx 'LimitNPROC=infinity' "$work/root/etc/systemd/system/kata-agent.service.d/50-kata-tasks.conf"
grep -qx 'kernel.threads-max = 4194304' "$work/root/etc/sysctl.d/50-kata-tasks.conf"

mkfs.erofs -zlz4hc -Enoinline_data "$work/new" "$work/root" >/dev/null
mb=$((($(stat -c %s "$work/new") + 1048575) / 1048576))
dd if="$image" of="$new" bs=512 count=$start status=none
cat "$work/new" >>"$new"
# A VMM that gives the guest the image as persistent memory takes one whose
# size is a multiple of 2 MiB only: Cloud Hypervisor refuses another, and the
# guest of QEMU finds no root.
total=$((start / 2048 + mb + 1))
total=$(((total + 1) / 2 * 2))
truncate -s $((total * 1048576)) "$new"
printf 'label: dos\nstart=%d, size=%d, type=83, bootable\n' $start $((mb * 2048)) |
	sfdisk -q --no-reread "$new"
test $(($(stat -c %s "$new") % 2097152)) = 0
