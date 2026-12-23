# 10. Troubleshooting

agent-sandbox fails closed: when a protection cannot be set up it refuses to start rather than weakening isolation
(spec 6).

| Symptom | Cause and fix |
|---|---|
| `untrusted sandbox config; run 'agent-sandbox trust'` | `.agent-sandbox/` is new or changed and there is no terminal. Run `agent-sandbox trust` interactively. |
| New sessions refused, asks for `stop` or `--replace` | The sandbox runs an older policy (config, mounts, resources, `secrets.env` presence) or another git mode. `agent-sandbox stop -n NAME` or `--replace`. If you passed `--git`, `--replace` is refused too: stop it or use another `-n NAME`. |
| Warning: sandbox runs an older image or binary | Stale only; still used. `stop` or `--replace` to pick up the new one. |
| `_init` fails, logs mention nftables | Load the module: `sudo modprobe nf_tables`. Logs are printed by the wrapper. |
| `no link-local nameserver (pasta's DNS forwarder) in resolv.conf` (Linux) or `no vmnet gateway nameserver` (macOS) | `/etc/resolv.conf` in the sandbox lacks the forwarder expected by `restricted`/`allowlist`. Check the host resolver / network setup. |
| Ready not seen within 10 s | The wrapper printed logs and removed the container; read them. A reused sandbox with active sessions is kept. |
| `secrets.env` refused | It must be a regular file, not a symlink, mode `0600`: `chmod 600 ~/.config/agent-sandbox/secrets.env`. |
| Profile not found / keychain unreachable | `agent-sandbox login NAME`; on Linux ensure a D-Bus session and an unlocked Secret Service. |
| Sandbox will not start, deny-list path is a symlink | A protected path (or a parent) is a symlink; replace it with a real file or directory. |
| Worktree mode refused on a reftable repo | Reftable cannot confine the agent to `asb/*`; use `ro` mode. |
| Worktree dir / registration mismatch | `git worktree prune`; nothing was deleted. |
| `mounts` entry refused | The error names the rule. Mount a narrower path, or read-only, or move a file into its own folder. |
| A tool cannot reach the internet in `allowlist` | It ignores the proxy, or the domain is not listed. Check `container logs`/`podman logs` for 403s; add to `allow_domains`. |
| Cannot reach a LAN service | Intended in `restricted`. Add its address to `allow_cidrs`. |
| Post-session warning about a path | The agent created a protected-looking path or nested `.git`. Inspect or delete it, then clear the findings file. |
| Refuses to start with `--strict` | Unresolved findings. Review and delete the paths and `~/.local/share/agent-sandbox/state/<id>/findings`. |
| cgo build refused | Rebuild with `CGO_ENABLED=0`. |
| macOS: "build with 'make build'" | The binary lacks the embedded guest binary; use `make install`. |
| macOS: service stopped | `container system start`. |
| macOS: builder hangs | `container builder delete`, retry. |
| macOS: case-insensitive volume refusal | See [chapter 9](09-macos.md#case-insensitive-apfs). |
| `prune` refuses non-interactively | Add `--yes` or `--dry-run`. |
| `prune volumes` keeps things | A container of the project still exists; use `prune containers volumes --force`. |

For anything else, inspect the container logs (`podman logs asb-<project-id>-<name>` or `container logs ...`). `_init`
logs the applied firewall rules and, on macOS, its exit code as the last line.
