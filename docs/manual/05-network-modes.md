# 5. Network modes

Set with `network = "..."` in config. Rules are applied with nftables inside the sandbox's network namespace by `_init`
(PID 1) before any session starts. The session user has no capabilities and cannot change them. If the rules cannot be
applied the sandbox does not start: there is no unfiltered fallback.

## restricted (default)

The internet is reachable. Rejected, with an immediate "No route to host":

- private and special ranges (`10/8`, `172.16/12`, `192.168/16`, `100.64/10`, `169.254/16`, multicast, loopback except
  via `lo`, IPv6 ULA, link-local, mapped and NAT64 ranges);
- the on-link subnets of the sandbox's interfaces (LAN hosts with public addresses, global IPv6 /64s);
- the host's own addresses (read at start) and their subnets, unless the prefix is very wide.

DNS goes only through pasta's forwarder (Linux) or the sandbox network gateway (macOS). `host.containers.internal`, the
gateway and the LAN are unreachable.

Exceptions: `allow_cidrs = ["192.168.1.50/32"]` for things like a local registry.

Caveat: an address the host gains after the sandbox started (VPN, new network) stays reachable until the sandbox
restarts (`agent-sandbox stop`).

## allowlist

Sessions can reach only a proxy on `127.0.0.1:3128` (set as `HTTP_PROXY`/`HTTPS_PROXY`, with `NO_PROXY=localhost,127.0.0.1`).
They cannot resolve names or connect anywhere directly. The proxy:

- allows the built-in agent endpoints: `api.anthropic.com`, `claude.ai`, `console.anthropic.com`, `api.openai.com`,
  `auth.openai.com`, `chatgpt.com`, `opencode.ai`, `models.dev`, plus your `allow_domains`;
- matches exact names (case-insensitive) or `*.suffix` (subdomains only, not the bare suffix);
- does no TLS interception; it is an HTTP CONNECT proxy (plain HTTP absolute-URI requests are forwarded too);
- refuses IP literals unless the IP is in `allow_cidrs`;
- applies the restricted rules to its own connections, so an allowed name resolving to a private address (DNS
  rebinding) is still refused;
- returns 403 for denied hosts and 502 for failed upstream connections; denials go to the container logs
  (`podman logs asb-<id>-<name>` on Linux, `container logs ...` on macOS).

Tools that ignore the proxy fail, by design. Telemetry endpoints are excluded on purpose.

```toml
network       = "allowlist"
allow_domains = ["github.com", "*.githubusercontent.com", "proxy.golang.org"]
```

## open

No filtering. The host is reachable through `host.containers.internal` (Linux) or the network gateway `x.y.z.1`
(macOS), as is the LAN.

## Choosing

| Goal | Mode |
|---|---|
| Normal development, no access to the host and LAN | `restricted` |
| Limit exfiltration; you know the needed domains | `allowlist` |
| You need the host or LAN and accept the risk | `open` |

`allowlist` reduces exfiltration but does not stop it: an agent can still send data through an allowed API.
