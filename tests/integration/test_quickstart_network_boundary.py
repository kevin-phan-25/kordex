from __future__ import annotations

import ipaddress
import json
import subprocess
import unittest
from unittest.mock import patch

from tests.integration import quickstart_network_boundary as boundary


class PrivateRouteCommandTests(unittest.TestCase):
    def test_network_subnet_parser_accepts_missing_and_null_ipam_fields(self) -> None:
        records = [
            {},
            {"IPAM": None},
            {"IPAM": {}},
            {"IPAM": {"Config": None}},
            {"IPAM": {"Config": [None, {}, {"Subnet": None}, {"Subnet": "invalid"}]}},
        ]
        self.assertEqual(boundary.configured_network_subnets(records), [])

    def test_network_subnet_parser_extracts_valid_ipv4_and_ipv6_entries(self) -> None:
        records = [{"IPAM": {"Config": [
            {"Subnet": "172.28.7.0/24"},
            {"Subnet": "fd12:3456:789a::/64"},
            {"Subnet": "172.28.7.9/24"},
        ]}}]
        self.assertEqual(
            boundary.configured_network_subnets(records),
            [ipaddress.ip_network("172.28.7.0/24"), ipaddress.ip_network("fd12:3456:789a::/64")],
        )

    def test_network_inspect_with_null_ipam_fails_as_missing_subnet_not_type_error(self) -> None:
        inspected = json.dumps([{"IPAM": {"Config": None}}])
        with patch.object(boundary, "_run", return_value=unittest.mock.Mock(stdout=inspected)):
            with self.assertRaisesRegex(RuntimeError, "no IPv4 subnet"):
                boundary.docker_network_subnet("network-without-ipam")

    def test_unused_subnet_selection_skips_overlapping_allocations(self) -> None:
        records = [{"IPAM": {"Config": [{"Subnet": "172.28.0.0/16"}]}}]
        selected = boundary.choose_unused_private_subnet(
            records,
            ["172.28.7.0/24", "172.29.7.0/24", "10.0.0.0/8"],
        )
        self.assertEqual(selected, ipaddress.ip_network("172.29.7.0/24"))

    def test_unused_subnet_selection_fails_when_every_candidate_overlaps(self) -> None:
        records = [{"IPAM": {"Config": [{"Subnet": "172.28.0.0/16"}]}}]
        with self.assertRaisesRegex(RuntimeError, "No unused private /24"):
            boundary.choose_unused_private_subnet(records, ["172.28.7.0/24"])

    def test_router_interface_is_resolved_from_route_output(self) -> None:
        self.assertEqual(boundary._route_interface("172.18.0.2 dev eth1 src 172.18.0.9"), "eth1")

    def test_router_route_parser_fails_closed_without_interface(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "no route"):
            boundary._route_interface("unreachable")

    def test_forwarding_allowlist_is_scoped_to_private_cluster_and_one_hub_port(self) -> None:
        route = boundary.PrivateRoute("spoke-c", ipaddress.ip_network("172.28.7.0/24"))
        with patch.object(boundary, "_run") as command:
            route._allow_one_port(32443, "172.18.0.2", "eth1", "eth0", "172.28.7.3")
        commands = [call.args[0] for call in command.call_args_list]
        self.assertIn(["docker", "exec", route.router_name, "iptables", "-w", "-P", "FORWARD", "DROP"], commands)
        outbound = next(item for item in commands if "--dport" in item)
        self.assertEqual(outbound[outbound.index("-s") + 1], "172.28.7.0/24")
        self.assertEqual(outbound[outbound.index("-d") + 1], "172.18.0.2")
        self.assertEqual(outbound[outbound.index("--dport") + 1], "32443")
        self.assertTrue(all(item[:3] == ["docker", "exec", route.router_name] for item in commands))

    def test_outage_blocks_only_forwarding_inside_disposable_router(self) -> None:
        route = boundary.PrivateRoute("spoke-c", ipaddress.ip_network("172.28.7.0/24"))
        with patch.object(boundary, "_run") as command:
            route.block_forwarding()
        commands = [call.args[0] for call in command.call_args_list]
        self.assertEqual(commands, [
            ["docker", "exec", route.router_name, "iptables", "-w", "-F", "FORWARD"],
            ["docker", "exec", route.router_name, "iptables", "-w", "-P", "FORWARD", "DROP"],
        ])

    def test_router_uses_startup_forwarding_and_explicit_routes_without_rp_filter_mutation(self) -> None:
        route = boundary.PrivateRoute("spoke-c-net", ipaddress.ip_network("172.28.7.0/24"))
        hub_ip = "172.18.0.2"
        spoke_ip = "172.28.7.2"
        router_private = "172.28.7.1"
        router_hub = "172.18.0.3"
        commands: list[list[str]] = []

        def fake_run(args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(args)
            output = ""
            if args[:3] == ["docker", "exec", route.router_name] and args[3:6] == ["ip", "route", "get"]:
                destination = args[6]
                interface = "eth1" if destination == hub_ip else "eth0"
                output = f"{destination} dev {interface}"
            elif args[:3] == ["docker", "exec", "spoke-node"] and args[3:6] == ["ip", "route", "get"]:
                output = f"{args[6]} via {router_private} dev eth0"
            elif args[:3] == ["docker", "exec", "hub-node"] and args[3:6] == ["ip", "route", "get"]:
                output = f"{args[6]} via {router_hub} dev eth0"
            return subprocess.CompletedProcess(args, 0, stdout=output, stderr="")

        with (
            patch.object(boundary, "docker_network_addresses", side_effect=[
                {"kind": hub_ip},
                {"spoke-c-net": spoke_ip},
                {"spoke-c-net": router_private, "kind": router_hub},
            ]),
            patch.object(boundary, "docker_network_subnet", side_effect=[
                ipaddress.ip_network("172.28.7.0/24"),
                ipaddress.ip_network("172.18.0.0/16"),
            ]),
            patch.object(boundary, "_run", side_effect=fake_run),
        ):
            evidence = route.establish("hub-node", "spoke-node", hub_ip)

        router_start = next(command for command in commands if command[:3] == ["docker", "run", "--detach"])
        self.assertIn("NET_ADMIN", router_start)
        self.assertEqual(router_start[router_start.index("--sysctl") + 1], "net.ipv4.ip_forward=1")
        self.assertNotIn("--privileged", router_start)
        self.assertFalse(any("sysctl" in command and command[:2] == ["docker", "exec"] for command in commands))
        self.assertIn(
            ["docker", "exec", "spoke-node", "ip", "route", "replace", "172.18.0.0/16", "via", router_private],
            commands,
        )
        self.assertIn(
            ["docker", "exec", "hub-node", "ip", "route", "replace", "172.28.7.0/24", "via", router_hub],
            commands,
        )
        self.assertTrue(any("iptables" in command and "--dport" in command and "31444" in command
                            for command in commands))
        self.assertEqual(evidence["hubNodeAddress"], hub_ip)
        self.assertEqual(evidence["spokeNodeAddress"], spoke_ip)


if __name__ == "__main__":
    unittest.main()
