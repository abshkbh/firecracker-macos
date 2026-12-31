"""Tests of the network, with rules as Exo writes them."""

import hashlib
import os
import socket
import threading
import time
import unittest

from fc import GUEST, Vm

DIRECT = f"""add table inet t
add chain inet t input {{ type filter hook input priority filter; policy accept; }}
add chain inet t forward {{ type filter hook forward priority filter; policy accept; }}
add chain inet t postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}
add rule inet t input iifname v ct state established,related counter accept
add rule inet t input iifname v counter drop
add rule inet t forward iifname v ip saddr != {GUEST}/30 counter drop
add rule inet t forward iifname v ip daddr {{ 10.0.0.0/8, 192.168.0.0/16 }} counter reject
add rule inet t forward iifname v counter accept
add rule inet t forward oifname v ct state established,related counter accept
add rule inet t forward oifname v counter drop
"""


def proxy(http=9, https=9, dns=9):
    rules = """add table inet t
add chain inet t prerouting { type nat hook prerouting priority dstnat; policy accept; }
add chain inet t input { type filter hook input priority filter; policy accept; }
add chain inet t forward { type filter hook forward priority filter; policy accept; }
add set inet t allowed_hosts { type ipv4_addr; flags timeout; timeout 1h; size 4096; }
"""
    for protocol, port, target in [("tcp", 80, http), ("tcp", 443, https), ("udp", 53, dns)]:
        rules += f"add rule inet t prerouting iifname v ip saddr {GUEST} {protocol} dport {port} counter dnat ip to 127.0.0.1:{target}\n"
        rules += f"add rule inet t input iifname v ct status dnat ip daddr 127.0.0.1 {protocol} dport {target} counter accept\n"
    return rules + """add rule inet t input iifname v ct direction reply ct state established,related counter accept
add rule inet t input iifname v counter reject
add rule inet t forward iifname v ip daddr @allowed_hosts meta l4proto tcp counter accept
add rule inet t forward iifname v counter reject
add rule inet t forward oifname v ip saddr @allowed_hosts meta l4proto tcp ct state established,related counter accept
add rule inet t forward oifname v counter drop
"""


def serve(handle):
    """A TCP server on the Mac. Returns its port."""
    listener = socket.create_server(("127.0.0.1", 0), backlog=128)

    def accept():
        while True:
            threading.Thread(target=handle, args=[listener.accept()[0]], daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return listener.getsockname()[1]


def echo(sock):
    """Sends back all data, and only then ends its side."""
    with sock:
        while data := sock.recv(1 << 16):
            sock.sendall(data)


def node(script):
    return f"node -e '{script}'"


# Tries a connection for up to 3 seconds and prints what happened and after how long.
CONNECT = """const s = Date.now(), c = require("net").connect({port: %d, host: "%s", timeout: 3000});
const end = what => { console.log(what, Date.now() - s); process.exit() };
c.on("connect", () => end("connected")).on("error", e => end(e.code)).on("timeout", () => end("timeout"));"""


class NetworkTest(unittest.TestCase):
    def outcome(self, vm, host, port):
        outcome, elapsed = vm.run(node(CONNECT % (port, host))).split()
        if outcome != "timeout":
            self.assertLess(int(elapsed), 1500)
        return outcome

    def test_proxied_connections_and_verdicts(self):
        dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dns.bind(("127.0.0.1", 0))

        def answer():
            while True:
                data, peer = dns.recvfrom(4096)
                dns.sendto(data[::-1], peer)

        threading.Thread(target=answer, daemon=True).start()
        port = serve(echo)
        with Vm() as vm:
            vm.config(rules=proxy(http=port, dns=dns.getsockname()[1])).boot()
            self.assertEqual(self.outcome(vm, "93.184.216.34", 80), "connected")
            # The proxy's port is closed: the guest's connection is refused, and not just closed.
            self.assertEqual(self.outcome(vm, "93.184.216.34", 443), "ECONNREFUSED")
            for host, port in [("93.184.216.34", 22), ("10.200.0.5", 80), ("10.200.0.1", 22)]:
                self.assertEqual(self.outcome(vm, host, port), "ECONNREFUSED", host)
            udp = """const s = require("dgram").createSocket("udp4");
                s.on("message", (m, r) => { console.log(String(m), r.address, r.port); process.exit() });
                s.send("abc", 53, "9.9.9.9"); setTimeout(() => process.exit(1), 3000);"""
            self.assertEqual(vm.run(node(udp)).split(), ["cba", "9.9.9.9", "53"])

    def test_data_is_complete_in_both_directions(self):
        port = serve(echo)
        script = """const {createHash, randomBytes} = require("crypto"), net = require("net");
            const block = randomBytes(1 << 20), sent = createHash("sha256"), got = createHash("sha256");
            let left = %d, size = 0; const start = Date.now();
            const c = net.connect(80, "93.184.216.34");
            const send = () => { while (left > 0) { left--; sent.update(block); if (!c.write(block)) return c.once("drain", send); } c.end(); };
            c.on("connect", send).on("data", d => { got.update(d); size += d.length; });
            c.on("end", () => console.log(size, sent.digest("hex") == got.digest("hex"), Date.now() - start));"""
        with Vm() as vm:
            vm.config(rules=proxy(http=port), vcpus=4).boot()
            size, same, elapsed = vm.run(node(script % 1000)).split()
            self.assertEqual([size, same], [str(1000 << 20), "true"])
            print(f"\n  1000 MiB in each direction: {1000 / int(elapsed) * 1000:.0f} MiB/s each")
            many = " & ".join([node(script % 5)] * 8)
            self.assertEqual(vm.run(f"({many}; wait)").count("true"), 8)

    def test_many_short_connections(self):
        port = serve(echo)
        script = """const net = require("net"); let open = 0, done = 0, bad = 0; const start = Date.now();
            const next = () => { if (done + bad + open >= 2000) { if (!open) console.log(done, bad, Date.now() - start); return; }
              open++; let got = ""; const id = "x" + done + "-" + open;
              const c = net.connect(80, "93.184.216.34", () => c.end(id));
              c.on("data", d => got += d).on("error", () => {}).on("close", () => { open--; got == id ? done++ : bad++; next(); }); };
            for (let i = 0; i < 50; i++) next();"""
        with Vm() as vm:
            vm.config(rules=proxy(http=port), vcpus=2).boot()
            done, bad, elapsed = vm.run(node(script)).split()
            self.assertEqual([done, bad], ["2000", "0"])
            before = vm.usage()
            print(f"\n  2000 connections in {elapsed} ms, {before:.0f} MiB afterwards")
            self.assertEqual(self.outcome(vm, "93.184.216.34", 80), "connected")

    def test_policy_changes_apply_to_open_connections(self):
        port = serve(echo)
        with Vm() as vm:
            vm.config(rules=proxy(http=port)).boot()
            script = """const c = require("net").connect(80, "93.184.216.34", () => c.write("x"));
                c.on("data", () => require("fs").writeFileSync("open", "")).on("error", () => {});
                c.on("close", () => require("fs").writeFileSync("closed", ""));"""
            vm.run(node(script) + " > /dev/null 2>&1 & while [ ! -e open ]; do sleep 0.05; done")
            self.assertIn("no such chain", vm.network("nft\nadd rule inet t bad accept")[1])
            vm.run("[ ! -e closed ]")
            self.assertEqual(vm.network(f"nft\ndelete table inet t\n{proxy()}")[1], "ok")
            time.sleep(0.2)
            vm.run("[ -e closed ]")
            self.assertEqual(self.outcome(vm, "93.184.216.34", 80), "ECONNREFUSED")

    def test_host_connects_to_the_guest(self):
        with Vm() as vm:
            vm.config(rules=proxy()).boot()
            server = """require("net").createServer({allowHalfOpen: true}, c => c.pipe(c)).listen(8080, () => require("fs").writeFileSync("up", ""))"""
            vm.run(node(server) + " > /dev/null 2>&1 & while [ ! -e up ]; do sleep 0.05; done")
            sock, answer = vm.network("connect 8080\n", finish=False)
            self.assertEqual(answer, "ok")
            data = os.urandom(20 << 20)
            threading.Thread(target=lambda: (sock.sendall(data), sock.shutdown(socket.SHUT_WR))).start()
            received = hashlib.sha256()
            while part := sock.recv(1 << 16):
                received.update(part)
            self.assertEqual(received.digest(), hashlib.sha256(data).digest())
            sock.close()
            sock, answer = vm.network("connect 8081\n", finish=False)
            self.assertEqual(answer, "connection refused")
            sock.close()

    def test_network_after_a_snapshot(self):
        port = serve(echo)
        with Vm() as vm:
            vm.config(rules=proxy(http=port)).boot()
            self.assertEqual(self.outcome(vm, "93.184.216.34", 80), "connected")
            vm.pause()
            vm.snapshot()
            vm.stop()
            vm.spawn()
            vm.load()
            self.assertEqual(self.outcome(vm, "93.184.216.34", 80), "connected")

    def test_internet_without_a_proxy(self):
        with Vm() as vm:
            vm.config(rules=DIRECT).boot()
            page = vm.run("""node -e 'fetch("https://example.com").then(r => r.text()).then(t => console.log(t))'""")
            self.assertIn("Example Domain", page)
            self.assertEqual(self.outcome(vm, "192.168.77.1", 80), "ECONNREFUSED")
            self.assertEqual(self.outcome(vm, "127.0.0.1", 80), "ECONNREFUSED")


if __name__ == "__main__":
    unittest.main()
