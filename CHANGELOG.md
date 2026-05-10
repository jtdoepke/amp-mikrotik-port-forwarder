# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [v0.2.2] - 2026-05-10

### Security

- Bump Go toolchain to 1.25.10 to pick up stdlib security fixes (GO-2026-4337, GO-2026-4340, GO-2026-4601, GO-2026-4602, GO-2026-4870, GO-2026-4918, GO-2026-4946, GO-2026-4947, GO-2026-4971).

### Changed

- Bump `codecov/codecov-action` from v5 to v6 to pick up `actions/github-script` v8 (Node.js 24).
- Opt CI workflows into Node.js 24 via `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24` as a forward-compat guard against other transitively-used Node.js 20 actions.

## [v0.2.1] - 2026-05-10

### Fixed

- Pass AMP session ID via `Authorization: Bearer` header instead of `SESSIONID` request body field. Resolves deprecation warnings logged by AMP on every API call.

## [v0.2.0] - 2026-01-03

### Added

- Instance and port filtering with `--exclude-instance` and `--exclude-port` flags
  - Exclude instances by InstanceName or FriendlyName patterns
  - Exclude specific ports from specific instances (e.g., `GameServer1:22`)
  - Pattern types: glob patterns (default) or regex (wrapped in `/pattern/`)
  - Environment variables: `AMP_SYNC_EXCLUDE_INSTANCES`, `AMP_SYNC_EXCLUDE_PORTS`

## [v0.1.4] - 2025-12-30

### Added

- Use `GetInstanceNetworkInfo` API for detailed port discovery. This provides:
  - Protocol support for TCP, UDP, or Both (same port on TCP and UDP)
  - Proper filtering by `IsFirewallTarget` and `Verified` flags
  - Port forwarding for Idle instances (not just Running), enabling SFTP access even when game servers are stopped
  - Port forwarding for ADS control panel SFTP port, enabling file access to the main control panel
- New `debug amp-network` command to inspect detailed network port info from AMP
- Requires `ADS.InstanceManagement.Reconfigure` permission for the AMP API user

### Fixed

- Fix `debug amp` command to properly support environment variables. Previously, environment variables like `AMP_SYNC_AMP_USERNAME` were not being read correctly. Now both `sync` and `debug amp` commands share the same configuration loading logic.

## [v0.1.3] - 2025-12-28

### Fixed

- Fix rules never being re-enabled after game servers restart. Previously, when all game servers stopped, rules were correctly disabled, but when servers restarted, the rules remained disabled because the `Disabled` field wasn't read from RouterOS and wasn't compared during update checks.
- Compare all desired rule properties (not just `dst-address`) when determining if a rule needs updating. This ensures changes to `to-addresses`, `src-address`, and `in-interface-list` also trigger updates.

## [v0.1.2] - 2025-12-28

### Fixed

- Update hairpin NAT rules when WAN hostname resolves to a new IP address. Previously, only port changes triggered rule updates.

## [v0.1.1] - 2025-12-28

### Fixed

- Add required `Accept: application/json` header to AMP API requests. Without this header, AMP returns an error response that was incorrectly parsed as a login failure.

## [v0.1.0] - 2025-12-27

### Added

- AMP API client for fetching game server instances and extracting ports
- Mikrotik RouterOS API client for managing firewall rules
- Support for chains of N routers from WAN-facing to internal
- Automatic NAT rule creation for TCP and UDP port forwarding
- Hairpin NAT support for LAN clients accessing via external hostname
- Configuration via CLI flags with `--router` repeatable flag
- Configuration via environment variables with `AMP_SYNC_` prefix
- Indexed router configuration via environment variables (e.g., `AMP_SYNC_ROUTER_0_ADDRESS`)
- Password file support for Kubernetes-style mounted secrets
- Dry-run mode for testing changes without applying them
- Continuous polling mode with configurable interval
- One-shot sync mode for cron/timer-based execution
- Debug command for testing AMP API connectivity
- Version command showing build information
- Verbose logging mode
- TLS support for RouterOS API connections (port 8729)
- Systemd service files for continuous and timer-based operation
- Docker container image using distroless base
- GoReleaser configuration for multi-platform releases (linux/amd64, linux/arm64)
- GitHub Actions CI pipeline with linting, testing, and security scanning
- GitHub Actions release pipeline for automated releases
- Dependabot configuration for Go modules, GitHub Actions, and Docker
- Comprehensive test coverage for reconciliation logic
- Mock implementations for AMP and Mikrotik clients

[Unreleased]: https://github.com/jtdoepke/amp-mikrotik-port-forwarder/compare/v0.2.2...HEAD
[v0.2.2]: https://github.com/jtdoepke/amp-mikrotik-port-forwarder/compare/v0.2.1...v0.2.2
[v0.2.1]: https://github.com/jtdoepke/amp-mikrotik-port-forwarder/compare/v0.2.0...v0.2.1
[v0.2.0]: https://github.com/jtdoepke/amp-mikrotik-port-forwarder/compare/v0.1.4...v0.2.0
[v0.1.4]: https://github.com/jtdoepke/amp-mikrotik-port-forwarder/compare/v0.1.3...v0.1.4
[v0.1.3]: https://github.com/jtdoepke/amp-mikrotik-port-forwarder/compare/v0.1.2...v0.1.3
[v0.1.2]: https://github.com/jtdoepke/amp-mikrotik-port-forwarder/compare/v0.1.1...v0.1.2
[v0.1.1]: https://github.com/jtdoepke/amp-mikrotik-port-forwarder/compare/v0.1.0...v0.1.1
[v0.1.0]: https://github.com/jtdoepke/amp-mikrotik-port-forwarder/releases/tag/v0.1.0
