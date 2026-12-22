from __future__ import annotations

import ipaddress
import json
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


if __name__ == "__main__":
    unittest.main()
