# wan-allowlist-updater

Repository: https://github.com/pdrakeweb/wan-allowlist-updater

A small container that keeps a public DNS (53/tcp+udp) and
DNS-over-TLS (853/tcp) source allowlist current when the home WAN
address is dynamic. It exists so a self-hosted DNS resolver can be
reachable from home over the public internet without being open to
the world.

## How it decides

Every `INTERVAL_SEC` (default 300) the updater:

1. Detects the public egress IP (Cloudflare trace endpoint by
   default) and looks up its ISP (`ipwho.is` by default).
2. Decides:
   - Egress inside the current WAN1 block: nothing to do.
   - ISP matches `WAN1_ISP_SUBSTR` (default `Armstrong`): the WAN1
     block (default `/24`) moves to contain the new address.
   - ISP matches `WAN2_ISP_SUBSTR` (default `T-Mobile`): record the
     egress as a `/32` (backup/cellular WAN, learned on failover;
     CGNAT egress is shared, so `/32` is the narrowest available).
   - Unknown ISP: record the egress `/32` only, leave the WAN1 block
     unchanged, log a warning.
3. Applies the allowlist (WAN1 block, plus WAN2 `/32` when known) to
   each configured target, then saves state and a heartbeat under
   `STATE_DIR` (`/state`). A single-writer `flock` prevents
   overlapping instances.

ISP matching is case- and punctuation-insensitive and each variable
accepts a comma-separated list of substrings.

## Apply targets

### Oracle Cloud Infrastructure security list

Updated over the OCI REST API with RSA-SHA256 request signing (no OCI
CLI in the image). Only the DNS ingress rules are replaced; every
other ingress rule, the egress rules, and the display name are
preserved as read. The list is read back after the update and the
DNS sources are verified; a mismatch fails the cycle.

### SSH forced command

The updater SSHes to `SSH_HOST` and sends only validated arguments:

```
--wan1-cidr 203.0.113.0/24 --wan2-ip 192.0.2.9
```

(`--wan2-ip none` until a WAN2 egress has been learned; `--dry-run`
is appended in dry-run mode.) Restrict the key on the remote host to
a forced command that parses those arguments and applies them to
whatever needs them there (firewall DNAT/FORWARD rules, the DNS
server's allowed-clients list, persistence across reboots). That
remote-side script is deliberately not part of this repository: it
is host-specific. Example `authorized_keys` restriction:

```
command="/usr/local/sbin/wan-allowlist-apply.sh $SSH_ORIGINAL_COMMAND",no-agent-forwarding,no-port-forwarding,no-pty,no-X11-forwarding ssh-ed25519 AAAA... wan-allowlist-updater
```

The remote script must validate `--wan1-cidr` as a CIDR and
`--wan2-ip` as an IPv4 address or `none` before using them, and
should back up what it changes before changing it.

If the key is not restricted to a forced command, set
`SSH_REMOTE_COMMAND` (for example
`sudo /usr/local/sbin/wan-allowlist-apply.sh`) and it is prepended to
the validated arguments.

## Credentials: mounted secrets directory, never env or image

All credential material lives outside the container in a host
directory bind-mounted read-only at `/run/secrets`:

```
/home/youruser/wan-allowlist/secrets/   directory mode 700
  oci_security_list_id    mode 600, one line
  oci_tenancy_ocid        mode 600, one line
  oci_user_ocid           mode 600, one line
  oci_fingerprint         mode 600, one line
  oci_api_key.pem         mode 600, OCI API signing private key
  oci_key_passphrase      mode 600, optional
  ssh_key                 mode 600, SSH private key
```

No credentials in the image, the Compose file, the repository, or
environment variables. Env carries non-secret configuration only.
Each file path can be overridden with a `*_FILE` env var (for example
`OCI_FINGERPRINT_FILE`), and `SECRETS_DIR` moves the directory.

The container runs as uid 10001 with a read-only root filesystem,
all capabilities dropped, and `no-new-privileges`. Make the secrets
directory/files readable by uid 10001 (for example `chown` to that
uid) while keeping 700/600 for everyone else.

A target is enabled when it is configured: the OCI target when
`oci_security_list_id` exists, the SSH target when `SSH_HOST` is
set. `ENABLE_OCI` / `ENABLE_SSH` (`1`/`0`) override that.

## Configuration (non-secret env)

| Variable | Default | Meaning |
|---|---|---|
| `INTERVAL_SEC` | `300` | Seconds between cycles |
| `STATE_DIR` | `/state` | State, log, lock, heartbeat |
| `SECRETS_DIR` | `/run/secrets` | Mounted secrets directory |
| `WAN1_ISP_SUBSTR` | `Armstrong` | Primary ISP substring(s) |
| `WAN2_ISP_SUBSTR` | `T-Mobile` | Backup ISP substring(s) |
| `WAN1_PREFIX_LEN` | `24` | WAN1 block size |
| `INITIAL_WAN1_CIDR` | unset | Seed WAN1 block before first detection |
| `EGRESS_URL` | Cloudflare trace | Egress IP detection endpoint |
| `ISP_URL_TEMPLATE` | `https://ipwho.is/{ip}` | ISP lookup URL |
| `DNS_TCP_PORTS` | `53,853` | Managed TCP ports |
| `DNS_UDP_PORTS` | `53` | Managed UDP ports |
| `OCI_REGION` | unset | OCI region (or `oci_region` secret file) |
| `SSH_HOST` / `SSH_USER` / `SSH_PORT` | unset / unset / `22` | SSH target |
| `SSH_REMOTE_COMMAND` | empty | Command prefix when no forced command |
| `SSH_STRICT_HOST_KEY_CHECKING` | `accept-new` | Passed to ssh |
| `DRY_RUN` | `0` | Detect/decide only, apply nothing |

## Run

```sh
cp compose.example.yml compose.yml   # adjust paths, host, region
mkdir -p state
docker compose up -d --build
docker compose logs -f
```

One-shot and dry-run modes (also usable outside Docker with
`python3 updater.py`, given `cryptography` and `ssh`):

```sh
python3 updater.py --once --dry-run --mock-egress 198.51.100.77 --mock-isp Armstrong
```

`--healthcheck` exits 0 when the heartbeat in `STATE_DIR` is fresh;
the image wires it up as the container `HEALTHCHECK`.

## Tests

```sh
python3 -m unittest discover -s tests -v
```

Covers the decision logic, OCI DNS rule replacement (non-DNS rules
preserved), the OCI signing canonical string (mock signer), secret
file loading, and remote-command argument validation. No network.

## Security notes

- The WAN1 `/24` deliberately allows the neighbors in that block to
  reach DNS/DoT. That is a tradeoff for a dynamic address; set
  `WAN1_PREFIX_LEN=32` if your address is stable enough, and keep
  rate limiting on the DNS host either way.
- Scope the OCI API key's user policy to managing the one security
  list (or its compartment/VCN) and nothing else.
- Scope the SSH key with a forced command as shown above; the key
  should be able to do nothing else on that host.
- State and logs contain your WAN addresses; treat `/state` as
  private.

## License

MIT. See `LICENSE`.
