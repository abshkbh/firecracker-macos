"""Runs Firecracker on macOS the way Exo does: the same kernel, boot arguments, devices and guest agent."""

import http.client
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = os.environ.get("GUEST", f"{ROOT}/build/guest")
BINARY = os.environ.get("FIRECRACKER", f"{ROOT}/build/bin/firecracker")
MKFS = "/opt/homebrew/opt/e2fsprogs/sbin/mkfs.ext4"
AGENT_PORT, READY_PORT = 10052, 10053
HOST, GATEWAY, GUEST = "10.200.0.1", "10.200.0.5", "10.200.0.6"


class Api(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost")
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(self.path)


def receive(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError(f"connection closed after {len(data)} of {size} bytes")
        data += part
    return data


class Vm:
    """A VM in its own directory, which is also Firecracker's working directory."""

    def __init__(self, directory=None, disk_gib=8):
        # Unix socket paths have to be short on macOS.
        self.dir = directory or tempfile.mkdtemp(prefix="fc", dir="/tmp")
        self.own_dir = directory is None
        self.process = self.ready = None
        self.disk_gib = disk_gib
        self.launcher = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.stop()
        if self.own_dir:
            shutil.rmtree(self.dir)

    def config(self, vcpus=2, mem=1024, serial=False, balloon=False, hotplug=None, dirty=True, args="", rules=None):
        for name in ["overlay", "workspace"]:
            path = f"{self.dir}/{name}.ext4"
            with open(path, "wb") as file:
                file.truncate(self.disk_gib << 30)
            subprocess.run([MKFS, "-q", "-F", path], check=True)
        drive = lambda name, path, read_only, cache: {
            "drive_id": name,
            "path_on_host": path,
            "is_root_device": False,
            "is_read_only": read_only,
            "cache_type": cache,
            "io_engine": "Sync",
        }
        console = "console=ttyS0 loglevel=7" if serial else "8250.nr_uarts=0 quiet loglevel=1"
        config = {
            "boot-source": {
                "kernel_image_path": f"{FILES}/vmlinux",
                "initrd_path": f"{FILES}/exo-firecracker-initramfs.cpio",
                "boot_args": f"reboot=k panic=1 pci=off rdinit=/init {console} {args} "
                "exo_workdir=/home/exo/workspace exo_workspace=/home/exo/workspace",
            },
            "drives": [
                drive("rootfs", f"{FILES}/rootfs.ext4", True, "Unsafe"),
                drive("overlay", f"{self.dir}/overlay.ext4", False, "Writeback"),
                drive("workspace", f"{self.dir}/workspace.ext4", False, "Writeback"),
            ],
            "machine-config": {
                "vcpu_count": vcpus,
                "mem_size_mib": mem,
                "smt": False,
                "track_dirty_pages": dirty,
                "huge_pages": "Transparent",
            },
            "vsock": {"guest_cid": 3, "uds_path": "v.sock"},
            "entropy": {},
        }
        if balloon:
            config["balloon"] = {
                "amount_mib": 0,
                "deflate_on_oom": True,
                "stats_polling_interval_s": 1,
                "free_page_reporting": True,
            }
        if hotplug:
            config["memory-hotplug"] = {"total_size_mib": hotplug, "block_size_mib": 2, "slot_size_mib": 128}
            config["boot-source"]["boot_args"] += (
                " memory_hotplug.memmap_on_memory=1 memhp_default_state=online"
            )
        if rules is not None:
            config["network-interfaces"] = [
                {"iface_id": "eth0", "guest_mac": "06:00:fc:00:00:06", "host_dev_name": "tap0"}
            ]
            config["boot-source"]["boot_args"] += (
                f" exo_guest_ip={GUEST} exo_gateway={GATEWAY} exo_prefix=30 exo_dns=1.1.1.1"
            )
            with open(f"{self.dir}/tap0", "w") as file:
                json.dump({"gateway": GATEWAY, "guest": GUEST, "host": HOST, "interface": "v", "rules": rules}, file)
        with open(f"{self.dir}/config.json", "w") as file:
            json.dump(config, file)
        return self

    def spawn(self, *args):
        if self.ready:
            self.ready.close()
        for name in ["api.sock", "v.sock", f"v.sock_{READY_PORT}"]:
            if os.path.exists(f"{self.dir}/{name}"):
                os.unlink(f"{self.dir}/{name}")
        # Unix sockets take at most 104 bytes, so connect to it from the directory.
        self.ready = socket.socket(socket.AF_UNIX)
        self.ready.bind(f"{self.dir}/v.sock_{READY_PORT}")
        self.ready.listen(1)
        self.ready.settimeout(20)
        log = open(f"{self.dir}/log", "w")
        self.process = subprocess.Popen(
            [*self.launcher, BINARY, "--api-sock", "api.sock", *args],
            cwd=self.dir,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        log.close()

    def boot(self):
        start = time.time()
        self.spawn("--config-file", "config.json")
        try:
            with self.ready.accept()[0] as sock:
                assert receive(sock, 1) == b"\1"
        except (TimeoutError, EOFError) as error:
            raise RuntimeError(f"guest did not start: {error}\n{self.log()[-6000:]}") from error
        return time.time() - start

    def log(self):
        with open(f"{self.dir}/log", errors="replace") as file:
            return file.read()

    def api(self, method, path, body=None):
        for _ in range(200):
            try:
                client = Api(f"{self.dir}/api.sock")
                client.request(method, path, body and json.dumps(body), {"Content-Type": "application/json"})
                break
            except (FileNotFoundError, ConnectionRefusedError):
                client.close()
                time.sleep(0.005)
        else:
            raise RuntimeError(f"no API socket\n{self.log()[-3000:]}")
        response = client.getresponse()
        data = response.read()
        client.close()
        if response.status >= 300:
            raise RuntimeError(f"{method} {path}: {response.status} {data.decode()}\n{self.log()[-3000:]}")
        return json.loads(data) if data else None

    def request(self, payload, timeout=60):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(timeout)
            sock.connect(f"{self.dir}/v.sock")
            sock.sendall(b"CONNECT %d\n" % AGENT_PORT)
            line = b""
            while not line.endswith(b"\n"):
                line += receive(sock, 1)
            assert line.startswith(b"OK "), line
            data = json.dumps({"protocol_version": 6, "payload": payload}).encode()
            sock.sendall(struct.pack(">I", len(data)) + data)
            size = struct.unpack(">I", receive(sock, 4))[0]
            response = json.loads(receive(sock, size))["payload"]
        if not response["ok"]:
            raise RuntimeError(response)
        return response

    def run(self, command, timeout=60):
        """Runs a shell command and returns its output."""
        response = self.request(
            {
                "type": "exec",
                "argv": ["/bin/sh", "-c", command],
                "env": {"PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"},
                "cwd": "/home/exo/workspace",
                "timeout_ms": timeout * 1000,
            },
            timeout + 5,
        )
        output = response.get("stdout") or ""
        if response.get("exit_code") != 0:
            raise RuntimeError(f"{command}: {response}")
        return output

    def pause(self):
        self.api("PATCH", "/vm", {"state": "Paused"})

    def resume(self):
        self.api("PATCH", "/vm", {"state": "Resumed"})

    def snapshot(self, kind="Diff"):
        self.api(
            "PUT",
            "/snapshot/create",
            {"snapshot_type": kind, "snapshot_path": "state", "mem_file_path": "memory"},
        )

    def load(self, dirty=True):
        self.api(
            "PUT",
            "/snapshot/load",
            {
                "snapshot_path": "state",
                "mem_backend": {"backend_type": "File", "backend_path": "memory"},
                "track_dirty_pages": dirty,
                "resume_vm": True,
            },
        )

    def network(self, request, finish=True):
        """Sends a request to the network. Returns the connection and the first line of the answer."""
        sock = socket.socket(socket.AF_UNIX)
        sock.settimeout(10)
        sock.connect(f"{self.dir}/tap0.sock")
        sock.sendall(request.encode())
        if finish:
            sock.shutdown(socket.SHUT_WR)
        answer = b""
        while not answer.endswith(b"\n") and (part := sock.recv(1)):
            answer += part
        return sock, answer.decode().strip()

    def usage(self):
        """The memory of the process in MiB as Activity Monitor shows it."""
        output = subprocess.run(
            ["footprint", str(self.process.pid)], capture_output=True, text=True
        ).stdout
        for line in output.splitlines():
            if "phys_footprint:" in line:
                value, unit = line.split()[1:3]
                return float(value) * {"KB": 1 / 1024, "MB": 1, "GB": 1024}[unit]
        raise RuntimeError(output)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        self.ready.close()
