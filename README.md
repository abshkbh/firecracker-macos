# Firecracker for macOS

[Firecracker](https://github.com/firecracker-microvm/firecracker) 1.19.0 as a native process on Apple
Silicon. It uses Apple's Hypervisor.framework, so there is no Linux VM around it. The API, the guest's
devices, and the snapshot code are Firecracker's own.

It is for developing on a Mac what runs on Firecracker in production, and is made for
[Exo](https://github.com/exoharness/exo). Do not run untrusted code with it in production. This is not
a project of the Firecracker team.

## Install

Take `firecracker` from a release archive, or build it. It needs macOS 15 or newer.

```sh
./build.sh     # build/bin/firecracker
```

The binary has to be signed with the right to use the hypervisor. `build.sh` does that, without an
Apple developer account.

## Test

The tests start VMs with Exo's guest. Put `vmlinux` and `exo-firecracker-initramfs.cpio` in
`build/guest`, or set `GUEST` to their directory.

```sh
test/rootfs.sh              # makes the disk of the test VMs, with Docker
test/run.sh [pattern...]
```

## How it works

`build.sh` downloads Firecracker's source, checks its hash, and applies `patches/firecracker.patch`.
Cargo replaces the crates through which Firecracker uses Linux with ones in `crates/` that have the
same API:

| Crate | Instead of Linux |
| --- | --- |
| `kvm-ioctls` | KVM, with Hypervisor.framework |
| `vmm-sys-util` | eventfd, epoll and timerfd, with pipes and kqueue. Added to the original crate |
| `network` | TAP devices and nftables, with a user-space network |
| `linux-libc`, `memfd`, `userfaultfd` | names and calls that macOS does not have |

To change the patch, edit the source in `build/firecracker` and save the difference:

```sh
git -C build/firecracker diff --no-ext-diff -- . ':!Cargo.lock' > patches/firecracker.patch
cp build/firecracker/Cargo.lock .
```

## Network

Firecracker opens the device `tap0` from its working directory, a JSON file with `gateway`, `guest`,
`host`, `interface`, and `rules`. The rules are the nftables commands that Exo writes on Linux.
Without rules nothing gets through, and a command that is not known is an error.

The socket `tap0.sock` next to that file takes one request per connection:

- `nft`, a line break, and commands until the end of the input. Either all or none apply. The answer
  is `ok` or the error.
- `connect <port>` and a line break connects to the guest. After the answer `ok` the socket carries
  the connection.

## What differs from Linux

- There is no jailer, and there are no seccomp filters. Exo confines the process with Seatbelt.
- Only the parts that Exo uses are supported: no vhost-user, io_uring, PCI devices from the host, page
  faults handled by another process, or huge pages.
- The network carries TCP and UDP over IPv4. It answers pings only for the gateway.
- Snapshots cannot move between a Mac and a Linux host.

## Release

Set `RELEASE` in `upstream.env`, and push the tag `v<RELEASE>`. GitHub builds the archive and
publishes it with its SHA-256.
