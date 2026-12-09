# Community capability status

This matrix describes the candidate scope, not a claim of general availability.
Status applies to the exact candidate and environment tested.

| Capability | Status | Limits |
| --- | --- | --- |
| Kubernetes inventory and enrollment | Demonstrated in a lab; exact-candidate acceptance required | Verify freshness and permissions for the target cluster. |
| Read-only observe profile | Available; maintenance disabled by default | Does not authorize infrastructure mutation. |
| Signed maintenance campaign and independent approval | Candidate acceptance required | Only documented worker operations in the acceptance contract. |
| Local operator/admission safety | Candidate acceptance required | Must be installed and explicitly enabled for maintenance. |
| Workload drain and recovery | Demonstrated in a lab; exact-candidate acceptance required | No universal zero-downtime claim. |
| Air-gapped installation | Candidate acceptance required | Requires the signed offline bundle and required internal service paths. |
| Linux package, kernel, reboot, and provider upgrades | Not production-qualified | Keep disabled unless separately qualified. |
| FIPS, SELinux-enforcing, AppArmor, Secure Boot, STIG/CIS | Not qualified as a complete product configuration | No formal FIPS certification claim. |
| Commercial endpoint security products | Not qualified | Vendor-specific compatibility remains unknown until tested. |
| Enterprise identity gateway and NMD token exchange | Planned private Enterprise workstream | Not included in Community. |

Community has no mandatory cloud provider or telemetry dependency. Optional
integrations must not bypass Kordex signatures, approvals, local veto, or
recovery controls.
