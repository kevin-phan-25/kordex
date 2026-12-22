"""Disposable private-route fixture for the exact-source Quickstart journey.

This uses two isolated Docker bridge networks and a narrowly filtered router
container based on the already pinned Kind node image. It never configures the
runner host's forwarding or firewall rules.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import subprocess


KIND_NODE_IMAGE = (
    "mirror.gcr.io/kindest/node@sha256:"
    "a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
)


def _run(args: list[str], *, timeout: int = 60, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=False)
    if check and result.returncode:
        raise RuntimeError(f"private-route fixture command failed ({PathName(args[0])}): {result.stderr[-1000:]}")
    return result


def PathName(value: str) -> str:
    return value.rsplit("/", 1)[-1]


def docker_network_addresses(container: str) -> dict[str, str]:
    records = json.loads(_run(["docker", "inspect", container]).stdout)
    if len(records) != 1:
        raise RuntimeError("private-route fixture could not identify one container")
    networks = records[0].get("NetworkSettings", {}).get("Networks", {})
    return {name: row.get("IPAddress", "") for name, row in networks.items()}


def docker_network_subnet(name: str) -> ipaddress.IPv4Network:
    rows = json.loads(_run(["docker", "network", "inspect", name]).stdout)
    if len(rows) != 1:
        raise RuntimeError("private-route fixture could not identify one Docker network")
    configs = rows[0].get("IPAM", {}).get("Config", [])
    for item in configs:
        try:
            network = ipaddress.ip_network(item.get("Subnet", ""), strict=True)
        except ValueError:
            continue
        if isinstance(network, ipaddress.IPv4Network):
            return network
    raise RuntimeError("private-route fixture network has no IPv4 subnet")


@dataclass
class PrivateRoute:
    private_network: str
    private_subnet: ipaddress.IPv4Network
    hub_network: str = "kind"
    router_name: str = "kordex-qs-private-router"

    def establish(self, hub_node: str, spoke_node: str, expected_hub_ip: str) -> dict[str, str]:
        """Route the isolated spoke through a test router to one Hub NodePort."""
        hub_nodes = docker_network_addresses(hub_node)
        spoke_nodes = docker_network_addresses(spoke_node)
        if self.hub_network not in hub_nodes or self.private_network not in spoke_nodes:
            raise RuntimeError("Hub and managed cluster are not attached to their expected isolated networks")
        if docker_network_subnet(self.private_network) != self.private_subnet:
            raise RuntimeError("private-route CIDR differs from the isolated Docker network configuration")
        hub_ip = str(ipaddress.ip_address(hub_nodes[self.hub_network]))
        spoke_ip = str(ipaddress.ip_address(spoke_nodes[self.private_network]))
        if hub_ip != expected_hub_ip:
            raise RuntimeError("Kubernetes Hub node identity differs from its private-route address")
        hub_subnet = docker_network_subnet(self.hub_network)
        if not self.private_subnet.is_private or not hub_subnet.is_private or self.private_subnet.overlaps(hub_subnet):
            raise RuntimeError("private-route and Hub networks must use distinct private ranges")

        _run([
            "docker", "run", "--detach", "--name", self.router_name,
            "--network", self.private_network, "--cap-add", "NET_ADMIN",
            "--sysctl", "net.ipv4.ip_forward=1", "--entrypoint", "/bin/sleep",
            KIND_NODE_IMAGE, "infinity",
        ])
        _run(["docker", "network", "connect", self.hub_network, self.router_name])
        router_addresses = docker_network_addresses(self.router_name)
        router_private = str(ipaddress.ip_address(router_addresses[self.private_network]))
        router_hub = str(ipaddress.ip_address(router_addresses[self.hub_network]))

        # Static routes on the two disposable Kind nodes force traffic through
        # the router rather than relying on Docker's host-level bridge routing.
        _run(["docker", "exec", spoke_node, "ip", "route", "replace", str(hub_subnet), "via", router_private])
        _run(["docker", "exec", hub_node, "ip", "route", "replace", str(self.private_subnet), "via", router_hub])
        _run(["docker", "exec", self.router_name, "sysctl", "-w", "net.ipv4.conf.all.rp_filter=0"])
        _run(["docker", "exec", self.router_name, "sysctl", "-w", "net.ipv4.conf.default.rp_filter=0"])

        router_hub_route = _run(["docker", "exec", self.router_name, "ip", "route", "get", hub_ip]).stdout
        router_spoke_route = _run(["docker", "exec", self.router_name, "ip", "route", "get", spoke_ip]).stdout
        hub_interface = _route_interface(router_hub_route)
        spoke_interface = _route_interface(router_spoke_route)
        self._allow_one_port(31444, hub_ip, hub_interface, spoke_interface, spoke_ip)

        spoke_route = _run(["docker", "exec", spoke_node, "ip", "route", "get", hub_ip]).stdout
        hub_route = _run(["docker", "exec", hub_node, "ip", "route", "get", spoke_ip]).stdout
        if f"via {router_private}" not in spoke_route or f"via {router_hub}" not in hub_route:
            raise RuntimeError("private Agent route is not using the isolated test router in both directions")
        self._addresses = {
            "hubNodeAddress": hub_ip,
            "spokeNodeAddress": spoke_ip,
            "hubNetworkCIDR": str(hub_subnet),
            "spokeNetworkCIDR": str(self.private_subnet),
            "routerSpokeAddress": router_private,
            "routerHubAddress": router_hub,
            "hubInterface": hub_interface,
            "spokeInterface": spoke_interface,
            "routerName": self.router_name,
        }
        return dict(self._addresses)

    def restrict_to_port(self, port: int) -> None:
        addresses = getattr(self, "_addresses", {})
        if not addresses or not 1 <= port <= 65535:
            raise RuntimeError("private-route fixture is not initialized")
        self._allow_one_port(
            port, addresses["hubNodeAddress"], addresses["hubInterface"],
            addresses["spokeInterface"], addresses["spokeNodeAddress"],
        )

    def block_forwarding(self) -> None:
        """Interrupt only the disposable spoke-to-Hub route."""
        _run(["docker", "exec", self.router_name, "iptables", "-w", "-F", "FORWARD"])
        _run(["docker", "exec", self.router_name, "iptables", "-w", "-P", "FORWARD", "DROP"])

    def _allow_one_port(self, port: int, hub_ip: str, hub_interface: str,
                        spoke_interface: str, spoke_ip: str) -> None:
        router = ["docker", "exec", self.router_name, "iptables", "-w"]
        _run(router + ["-F", "FORWARD"])
        _run(router + ["-P", "FORWARD", "DROP"])
        _run(router + [
            "-A", "FORWARD", "-i", spoke_interface, "-o", hub_interface,
            "-s", str(self.private_subnet), "-d", hub_ip, "-p", "tcp",
            "--dport", str(port), "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED", "-j", "ACCEPT",
        ])
        _run(router + [
            "-A", "FORWARD", "-i", hub_interface, "-o", spoke_interface,
            "-s", hub_ip, "-d", str(self.private_subnet), "-p", "tcp",
            "--sport", str(port), "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT",
        ])


def _route_interface(route: str) -> str:
    fields = route.split()
    try:
        index = fields.index("dev")
        interface = fields[index + 1]
    except (ValueError, IndexError):
        raise RuntimeError("private router has no route for an attached test network") from None
    if not interface or not interface.startswith("eth"):
        raise RuntimeError("private router interface did not match the isolated test-network contract")
    return interface
