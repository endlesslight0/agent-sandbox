# 7. Credentials

Agents need tokens. Host logins (`~/.claude`, `~/.config/opencode`, ...) are never mounted and homes are per project, so
a login inside one sandbox does not carry over. There are two mechanisms, and both can be used together.

| | Keychain profiles | `secrets.env` |
|---|---|---|
| Stored in | host keychain | plaintext file, mode `0600` |
| Reaches | one session | every session of a sandbox, plus PID 1 |
| In `inspect` output | no | yes |
| Change takes effect | next session | after `stop` / `--replace` |

If both set a variable, the profile wins. Order: `secrets.env`, config `env`, profile, then the wrapper's own variables.

## Keychain profiles (preferred)

A profile is a named set of `KEY=VALUE` variables in the macOS login keychain, or the Linux Secret Service `login`
collection (gnome-keyring, KWallet; a D-Bus session bus is required, otherwise agent-sandbox refuses).

```sh
agent-sandbox login claude                 # preset: CLAUDE_CODE_OAUTH_TOKEN, ANTHROPIC_API_KEY
agent-sandbox login opencode               # preset: OPENCODE_API_KEY, ANTHROPIC_API_KEY, OPENAI_API_KEY
agent-sandbox login work --preset claude   # second profile with claude prompts
agent-sandbox login ci < vars.env          # no terminal: KEY=VALUE lines from stdin
agent-sandbox profiles                     # names and variable names, never values
agent-sandbox logout work
agent-sandbox --profile claude -- claude
```

- On a terminal `login` prompts for each preset variable (Enter skips), then for extra variables; input is not echoed.
  Replacing an existing profile asks first; without a terminal it is refused unless you pass `--yes` (`-y`). A profile needs at least one variable.
- Profile names: `[a-z0-9][a-z0-9-]{0,30}`. Keys follow the config `env` rules. Values are non-empty, no NUL. At most
  about 2 KB per profile.
- `claude setup-token` on the host produces the token for `CLAUDE_CODE_OAUTH_TOKEN`.
- Select a profile per run with `--profile NAME`, or set `profile = "claude"` in the global or project config.
  `--profile=""` runs without one.
- Each write is read back and compared; a failed verification means nothing is reported as saved.
- The profile is read at the start of the invocation. A missing profile or an unreachable keychain fails before any
  image or container step.
- Delivery: values go into the environment of the `podman exec` / `container exec` process; the command line carries
  only `--env KEY`. Values are never in argv, files or the container configuration.
- Non-Anthropic/OpenAI providers need `allow_domains` in `allowlist` mode.

## secrets.env

`~/.config/agent-sandbox/secrets.env`, global only, one `KEY=value` per line (for example `CLAUDE_CODE_OAUTH_TOKEN`,
`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`).

- It must be a regular file (not a symlink) with mode exactly `0600`; otherwise agent-sandbox refuses to start and
  prints the `chmod`.
- The runtime reads it (`--env-file`); agent-sandbox does not parse it.
- It is read when the container starts. After editing, `agent-sandbox stop` (or `--replace`). Creating or deleting it
  changes the sandbox's policy hash, so new sessions are refused until restart.
- Values are visible to anyone running `podman inspect` / `container inspect` as you.

## Advice

The agent can read whatever it is given. Use narrowly scoped, revocable tokens. In `open` and `restricted` modes it can
send them anywhere. See [chapter 11](11-security.md).
