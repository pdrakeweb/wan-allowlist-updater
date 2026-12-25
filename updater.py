#!/usr/bin/env python3
"""Dynamic WAN allowlist updater (container-friendly, env-configured).

Keeps a public DNS (53/tcp+udp) and DNS-over-TLS (853/tcp) source
allowlist current when the home WAN address is dynamic:

  WAN1 (primary ISP): the /24 (configurable prefix length) containing
    the current egress address. When the address moves outside that
    block, the block moves with it.
  WAN2 (backup ISP, e.g. cellular CGNAT): the egress /32 only, learned
    when traffic actually egresses via WAN2 (failover).
  Unknown ISP: record the egress /32 only, leave the WAN1 block
    unchanged, and log a warning.

Detection: public egress IP via a trace endpoint (Cloudflare by
default) plus an ISP lookup (ipwho.is by default) to tell a WAN1
address change apart from a WAN2 failover.

Apply targets (each enabled only when configured):
  1. An Oracle Cloud Infrastructure (OCI) security list, updated over
     the OCI REST API with RSA-SHA256 request signing. Only the DNS
     ingress rules are replaced; all other rules are preserved, and
     the result is read back and verified.
  2. A host reachable over SSH, invoked as a forced command with
     validated ``--wan1-cidr`` / ``--wan2-ip`` arguments. The remote
     side (firewall DNAT/FORWARD rules, DNS server allowed clients,
     persistence) is intentionally out of scope for this program; see
     the README for the forced-command contract.

State, log, lock, and heartbeat live in ``STATE_DIR`` (default
``/state``). A single-writer flock prevents overlapping instances.
``--dry-run`` / ``DRY_RUN=1`` detects and decides without applying or
saving state. ``--mock-egress`` / ``--mock-isp`` (or the matching env
vars) exercise the decision path without live lookups.
"""
from __future__ import annotations

import argparse
import base64
import email.utils
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

# --------------------------------------------------------------------------
# Configuration (all via environment; see README for the full table)
# --------------------------------------------------------------------------


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_list(name: str, default: str) -> list[str]:
    raw = os.environ.get(name, default)
    return [part.strip() for part in raw.split(",") if part.strip()]


def _read_secret_file(secrets_dir: str, filename: str, path_env: str) -> str | None:
    """Read one credential value from a file in the secrets directory.

    Credentials never come from environment variables, the image, or
    the Compose file. The host secrets directory (mode 700, files
    mode 600) is bind-mounted read-only, by default at /run/secrets.
    ``path_env`` may point at an alternate file path (non-secret).
    """
    path = os.environ.get(path_env) or os.path.join(secrets_dir, filename)
    try:
        with open(path, encoding="utf-8") as fh:
            value = fh.read().strip()
    except OSError:
        return None
    return value or None


class Config:
    def __init__(self) -> None:
        self.state_dir = os.environ.get("STATE_DIR", "/state")
        self.interval_sec = int(os.environ.get("INTERVAL_SEC", "300"))
        self.dry_run = _env_bool("DRY_RUN")
        self.wan1_isp_substrings = _env_list("WAN1_ISP_SUBSTR", "Armstrong")
        self.wan2_isp_substrings = _env_list("WAN2_ISP_SUBSTR", "T-Mobile")
        self.wan1_prefix_len = int(os.environ.get("WAN1_PREFIX_LEN", "24"))
        self.initial_wan1_cidr = os.environ.get("INITIAL_WAN1_CIDR") or None
        self.egress_url = os.environ.get(
            "EGRESS_URL", "https://cloudflare.com/cdn-cgi/trace"
        )
        self.isp_url_template = os.environ.get(
            "ISP_URL_TEMPLATE", "https://ipwho.is/{ip}"
        )
        self.dns_tcp_ports = [
            int(p) for p in _env_list("DNS_TCP_PORTS", "53,853")
        ]
        self.dns_udp_ports = [int(p) for p in _env_list("DNS_UDP_PORTS", "53")]

        # Credentials live outside the container in a host directory
        # bind-mounted read-only (default /run/secrets). Environment
        # variables carry non-secret configuration only.
        self.secrets_dir = os.environ.get("SECRETS_DIR", "/run/secrets")

        # OCI target (enabled when a security list id file is present,
        # unless ENABLE_OCI explicitly says otherwise). IDs and the
        # key fingerprint are read from files, never from env.
        self.oci_security_list_id = _read_secret_file(
            self.secrets_dir, "oci_security_list_id", "OCI_SECURITY_LIST_ID_FILE"
        )
        self.oci_region = os.environ.get("OCI_REGION") or _read_secret_file(
            self.secrets_dir, "oci_region", "OCI_REGION_FILE"
        )
        self.oci_tenancy_ocid = _read_secret_file(
            self.secrets_dir, "oci_tenancy_ocid", "OCI_TENANCY_OCID_FILE"
        )
        self.oci_user_ocid = _read_secret_file(
            self.secrets_dir, "oci_user_ocid", "OCI_USER_OCID_FILE"
        )
        self.oci_fingerprint = _read_secret_file(
            self.secrets_dir, "oci_fingerprint", "OCI_FINGERPRINT_FILE"
        )
        self.oci_private_key_path = os.environ.get(
            "OCI_PRIVATE_KEY_PATH",
            os.path.join(self.secrets_dir, "oci_api_key.pem"),
        )
        self.oci_key_passphrase = _read_secret_file(
            self.secrets_dir, "oci_key_passphrase", "OCI_KEY_PASSPHRASE_FILE"
        )
        self.enable_oci = _env_bool(
            "ENABLE_OCI", default=self.oci_security_list_id is not None
        )

        # SSH forced-command target (enabled when a host is configured,
        # unless ENABLE_SSH explicitly says otherwise).
        self.ssh_host = os.environ.get("SSH_HOST") or None
        self.ssh_user = os.environ.get("SSH_USER") or None
        self.ssh_port = int(os.environ.get("SSH_PORT", "22"))
        self.ssh_key_path = os.environ.get(
            "SSH_KEY_PATH", os.path.join(self.secrets_dir, "ssh_key")
        )
        self.ssh_known_hosts_path = os.environ.get(
            "SSH_KNOWN_HOSTS_PATH", os.path.join(self.state_dir, "known_hosts")
        )
        self.ssh_strict_host_key_checking = os.environ.get(
            "SSH_STRICT_HOST_KEY_CHECKING", "accept-new"
        )
        # Empty means: rely on an authorized_keys forced command and
        # send only the validated arguments. Set this to prepend a
        # command (e.g. "sudo /usr/local/sbin/wan-allowlist-apply.sh")
        # when the key is not restricted to a forced command.
        self.ssh_remote_command = os.environ.get("SSH_REMOTE_COMMAND", "")
        self.enable_ssh = _env_bool("ENABLE_SSH", default=self.ssh_host is not None)

        self.mock_egress = os.environ.get("MOCK_EGRESS") or None
        self.mock_isp = os.environ.get("MOCK_ISP", "")

    def validate(self) -> None:
        if not 0 <= self.wan1_prefix_len <= 32:
            raise ValueError("WAN1_PREFIX_LEN must be between 0 and 32")
        if self.initial_wan1_cidr:
            ipaddress.ip_network(self.initial_wan1_cidr, strict=False)
        if self.enable_oci:
            missing = [
                name
                for name, value in (
                    ("oci_security_list_id", self.oci_security_list_id),
                    ("OCI_REGION (env or oci_region file)", self.oci_region),
                    ("oci_tenancy_ocid", self.oci_tenancy_ocid),
                    ("oci_user_ocid", self.oci_user_ocid),
                    ("oci_fingerprint", self.oci_fingerprint),
                )
                if not value
            ]
            if missing:
                raise ValueError(
                    "OCI target enabled but missing secret file(s) in "
                    f"{self.secrets_dir}: " + ", ".join(missing)
                )
        if self.enable_ssh and not self.ssh_host:
            raise ValueError("SSH target enabled but SSH_HOST is not set")


# --------------------------------------------------------------------------
# Logging / state / heartbeat
# --------------------------------------------------------------------------


class Store:
    """State, log, and heartbeat files under one directory."""

    def __init__(self, state_dir: str, initial_wan1_cidr: str | None) -> None:
        self.state_dir = state_dir
        self.state_path = os.path.join(state_dir, "state.json")
        self.log_path = os.path.join(state_dir, "updater.log")
        self.heartbeat_path = os.path.join(state_dir, "heartbeat.json")
        self.default_state = {"wan1_cidr": initial_wan1_cidr, "wan2_ip": None}
        os.makedirs(state_dir, exist_ok=True)

    def log(self, msg: str) -> None:
        line = f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {msg}"
        print(line, flush=True)
        try:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass  # stdout (container log) still has it

    def load_state(self) -> dict:
        try:
            with open(self.state_path, encoding="utf-8") as fh:
                return {**self.default_state, **json.load(fh)}
        except (OSError, ValueError):
            return dict(self.default_state)

    def _atomic_write_json(self, path: str, payload: dict) -> None:
        tmp = f"{path}.tmp.{os.getpid()}"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, path)

    def save_state(self, state: dict) -> None:
        self._atomic_write_json(self.state_path, state)

    def heartbeat(self, ok: bool, detail: dict) -> None:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "epoch": time.time(),
            "ok": ok,
            **detail,
        }
        try:
            self._atomic_write_json(self.heartbeat_path, payload)
        except OSError as exc:
            self.log(f"heartbeat write failed: {exc}")


def acquire_lock(state_dir: str):
    """Single-writer lock; returns the open file object or None if held."""
    os.makedirs(state_dir, exist_ok=True)
    fh = open(os.path.join(state_dir, "updater.lock"), "a+", encoding="utf-8")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return None
    return fh  # keep referenced for the process lifetime


# --------------------------------------------------------------------------
# Detection and decision
# --------------------------------------------------------------------------


def detect_egress(url: str) -> str:
    with urllib.request.urlopen(url, timeout=15) as resp:
        body = resp.read().decode("utf-8", "replace")
    for line in body.splitlines():
        if line.startswith("ip="):
            ip = line[3:].strip()
            ipaddress.ip_address(ip)  # validate
            return ip
    raise RuntimeError(f"no ip= line in egress trace from {url}")


def detect_isp(url_template: str, ip: str, log) -> str:
    try:
        req = urllib.request.Request(
            url_template.format(ip=ip),
            headers={"User-Agent": "wan-allowlist-updater"},
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.load(resp)
        # ipwho.is shape; tolerate a flat {"isp": ...} shape too.
        return (data.get("connection") or {}).get("isp") or data.get("isp") or ""
    except Exception as exc:  # lookup failure -> unknown ISP path
        log(f"isp lookup failed: {exc}")
        return ""


def _normalize(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _isp_matches(isp: str, substrings: list[str]) -> bool:
    normalized_isp = _normalize(isp)
    return any(
        _normalize(sub) and _normalize(sub) in normalized_isp for sub in substrings
    )


def decide(
    state: dict,
    egress: str,
    isp: str,
    wan1_substrings: list[str],
    wan2_substrings: list[str],
    wan1_prefix_len: int = 24,
) -> tuple[dict, bool, str]:
    """Return (new_state, changed, reason). Pure; unit-tested."""
    ipaddress.ip_address(egress)  # validate
    new = dict(state)
    wan1_cidr = new.get("wan1_cidr")
    if wan1_cidr and ipaddress.ip_address(egress) in ipaddress.ip_network(
        wan1_cidr, strict=False
    ):
        return new, False, "egress inside WAN1 block"
    if _isp_matches(isp, wan1_substrings):
        moved = str(
            ipaddress.ip_network(f"{egress}/{wan1_prefix_len}", strict=False)
        )
        if moved == wan1_cidr:
            return new, False, "WAN1 block unchanged"
        new["wan1_cidr"] = moved
        return new, True, f"WAN1 address moved, block -> {moved}"
    if _isp_matches(isp, wan2_substrings):
        if new.get("wan2_ip") != egress:
            new["wan2_ip"] = egress
            return new, True, f"WAN2 egress learned {egress}/32"
        return new, False, "WAN2 egress unchanged"
    if new.get("wan2_ip") != egress:
        new["wan2_ip"] = egress
        return (
            new,
            True,
            f"WARNING unknown ISP {isp!r}: recording egress /32 only, "
            "WAN1 block unchanged",
        )
    return new, False, f"WARNING unknown ISP {isp!r}: egress unchanged"


def allowlist_sources(state: dict) -> list[str]:
    sources = []
    if state.get("wan1_cidr"):
        sources.append(str(ipaddress.ip_network(state["wan1_cidr"], strict=False)))
    if state.get("wan2_ip"):
        sources.append(f"{ipaddress.ip_address(state['wan2_ip'])}/32")
    if not sources:
        raise RuntimeError("no allowlist sources in state (WAN1 block unknown)")
    return sources


# --------------------------------------------------------------------------
# OCI security list via REST (RSA-SHA256 request signing)
# --------------------------------------------------------------------------

OCI_API_VERSION = "20160918"


def build_signing_string(
    method: str,
    path: str,
    host: str,
    date: str,
    body: bytes | None = None,
) -> tuple[str, list[str], dict[str, str]]:
    """Build the OCI canonical signing string. Pure; unit-tested.

    Returns (signing_string, signed_header_names, extra_headers).
    For requests with a body, OCI also requires x-content-sha256,
    content-type, and content-length to be signed.
    """
    headers = [
        ("(request-target)", f"{method.lower()} {path}"),
        ("host", host),
        ("date", date),
    ]
    extra: dict[str, str] = {}
    if body is not None:
        extra = {
            "x-content-sha256": base64.b64encode(
                hashlib.sha256(body).digest()
            ).decode("ascii"),
            "content-type": "application/json",
            "content-length": str(len(body)),
        }
        headers.extend(extra.items())
    signing_string = "\n".join(f"{name}: {value}" for name, value in headers)
    return signing_string, [name for name, _ in headers], extra


def sign_oci_request(
    cfg: Config,
    method: str,
    path: str,
    host: str,
    body: bytes | None = None,
    date: str | None = None,
    signer=None,
) -> dict[str, str]:
    """Return headers (including Authorization) for one OCI request.

    ``signer`` is injectable for tests; by default the RSA private key
    at OCI_PRIVATE_KEY_PATH is loaded with the ``cryptography`` package
    and used for an RSASSA-PKCS1v15 / SHA-256 signature.
    """
    date = date or email.utils.formatdate(usegmt=True)
    signing_string, header_names, extra = build_signing_string(
        method, path, host, date, body
    )
    if signer is None:
        signer = _load_rsa_signer(cfg)
    signature = base64.b64encode(signer(signing_string.encode("utf-8"))).decode(
        "ascii"
    )
    key_id = f"{cfg.oci_tenancy_ocid}/{cfg.oci_user_ocid}/{cfg.oci_fingerprint}"
    authorization = (
        f'Signature version="1",keyId="{key_id}",algorithm="rsa-sha256",'
        f'headers="{" ".join(header_names)}",signature="{signature}"'
    )
    return {"date": date, "authorization": authorization, **extra}


def _load_rsa_signer(cfg: Config):
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    with open(cfg.oci_private_key_path, "rb") as fh:
        key = serialization.load_pem_private_key(
            fh.read(),
            password=cfg.oci_key_passphrase.encode() if cfg.oci_key_passphrase else None,
        )

    def signer(message: bytes) -> bytes:
        return key.sign(message, padding.PKCS1v15(), hashes.SHA256())

    return signer


class OciClient:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.host = f"iaas.{cfg.oci_region}.oraclecloud.com"
        self.base_path = f"/{OCI_API_VERSION}/securityLists"

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = sign_oci_request(self.cfg, method, path, self.host, body)
        req = urllib.request.Request(
            f"https://{self.host}{path}", data=body, method=method, headers=headers
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            raise RuntimeError(f"OCI {method} {path} -> HTTP {exc.code}: {detail}")
        return json.loads(raw) if raw.strip() else {}

    def get_security_list(self, security_list_id: str) -> dict:
        return self._request("GET", f"{self.base_path}/{security_list_id}")

    def update_security_list(self, security_list_id: str, payload: dict) -> dict:
        return self._request("PUT", f"{self.base_path}/{security_list_id}", payload)


def is_dns_rule(rule: dict, tcp_ports: list[int], udp_ports: list[int]) -> bool:
    """True for ingress rules this program manages (DNS ports only)."""
    protocol = str(rule.get("protocol"))
    if protocol == "6":
        options, ports = rule.get("tcpOptions") or {}, tcp_ports
    elif protocol == "17":
        options, ports = rule.get("udpOptions") or {}, udp_ports
    else:
        return False
    port_range = options.get("destinationPortRange") or {}
    return port_range.get("min") in ports and port_range.get("max") in ports


def build_dns_rules(
    sources: list[str], tcp_ports: list[int], udp_ports: list[int]
) -> list[dict]:
    rules = []
    for source in sources:
        for protocol, options_key, ports in (
            ("17", "udpOptions", udp_ports),
            ("6", "tcpOptions", tcp_ports),
        ):
            for port in ports:
                rules.append(
                    {
                        "protocol": protocol,
                        "source": source,
                        "sourceType": "CIDR_BLOCK",
                        "isStateless": False,
                        "description": (
                            f"DNS {'udp' if protocol == '17' else 'tcp'}/{port} "
                            "WAN allowlist (wan-allowlist-updater)"
                        ),
                        options_key: {
                            "destinationPortRange": {"min": port, "max": port}
                        },
                    }
                )
    return rules


def replace_dns_rules(
    existing_rules: list[dict],
    sources: list[str],
    tcp_ports: list[int],
    udp_ports: list[int],
) -> list[dict]:
    """Preserve every non-DNS rule verbatim; replace the DNS rules."""
    kept = [r for r in existing_rules if not is_dns_rule(r, tcp_ports, udp_ports)]
    return kept + build_dns_rules(sources, tcp_ports, udp_ports)


def update_oci(cfg: Config, store: Store, state: dict, dry_run: bool) -> None:
    sources = allowlist_sources(state)
    if dry_run:
        store.log(f"oci: dry-run, would set DNS sources to {sources}")
        return
    client = OciClient(cfg)
    current = client.get_security_list(cfg.oci_security_list_id)
    existing = current.get("ingressSecurityRules") or []
    new_ingress = replace_dns_rules(
        existing, sources, cfg.dns_tcp_ports, cfg.dns_udp_ports
    )
    store.log(
        f"oci: {len(existing)} ingress rules -> {len(new_ingress)} "
        f"(dns sources {sources})"
    )
    payload: dict = {"ingressSecurityRules": new_ingress}
    # Preserve the rest of the list exactly as read.
    if current.get("egressSecurityRules") is not None:
        payload["egressSecurityRules"] = current["egressSecurityRules"]
    if current.get("displayName"):
        payload["displayName"] = current["displayName"]
    client.update_security_list(cfg.oci_security_list_id, payload)
    after = client.get_security_list(cfg.oci_security_list_id)
    got = sorted(
        {
            rule["source"]
            for rule in (after.get("ingressSecurityRules") or [])
            if is_dns_rule(rule, cfg.dns_tcp_ports, cfg.dns_udp_ports)
        }
    )
    store.log(f"oci verified dns sources: {got}")
    if got != sorted(sources):
        raise RuntimeError(
            f"oci verify mismatch: expected {sorted(sources)}, got {got}"
        )


# --------------------------------------------------------------------------
# SSH forced-command target
# --------------------------------------------------------------------------


def build_remote_command(cfg: Config, state: dict, dry_run: bool) -> str:
    """Validated argument string for the remote apply command.

    Values are parsed as IP network/address objects and re-rendered,
    so nothing unvalidated can reach the remote shell. The WAN2 value
    is the literal ``none`` until a WAN2 egress has been learned.
    """
    wan1 = str(ipaddress.ip_network(state["wan1_cidr"], strict=False))
    wan2 = (
        str(ipaddress.ip_address(state["wan2_ip"])) if state.get("wan2_ip") else "none"
    )
    args = f"--wan1-cidr {wan1} --wan2-ip {wan2}"
    if dry_run:
        args += " --dry-run"
    prefix = cfg.ssh_remote_command.strip()
    return f"{prefix} {args}" if prefix else args


def update_ssh(cfg: Config, store: Store, state: dict, dry_run: bool) -> None:
    remote_command = build_remote_command(cfg, state, dry_run)
    destination = f"{cfg.ssh_user}@{cfg.ssh_host}" if cfg.ssh_user else cfg.ssh_host
    if dry_run and not cfg.ssh_host:
        store.log(f"ssh: dry-run, would run on <unset host>: {remote_command}")
        return
    cmd = [
        "ssh",
        "-n",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=20",
        "-o", "IdentitiesOnly=yes",
        "-o", "PreferredAuthentications=publickey",
        "-o", "GSSAPIAuthentication=no",
        "-o", f"StrictHostKeyChecking={cfg.ssh_strict_host_key_checking}",
        "-o", f"UserKnownHostsFile={cfg.ssh_known_hosts_path}",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-p", str(cfg.ssh_port),
        "-i", cfg.ssh_key_path,
        destination,
        remote_command,
    ]
    store.log(f"ssh: {destination}: {remote_command}")
    if dry_run:
        # Still exercise the remote side's own --dry-run when a host is
        # configured; it must not change anything there either.
        pass
    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL
    )
    output = (result.stdout + result.stderr).strip()
    if output:
        store.log("ssh remote: " + output.splitlines()[-1])
    if result.returncode != 0:
        raise RuntimeError(f"ssh apply failed (rc={result.returncode}): {output[:400]}")


# --------------------------------------------------------------------------
# Main loop
# --------------------------------------------------------------------------


def run_cycle(
    cfg: Config,
    store: Store,
    mock_egress: str | None,
    mock_isp: str,
    force_apply: bool,
) -> dict:
    state = store.load_state()
    egress = mock_egress or detect_egress(cfg.egress_url)
    isp = mock_isp if mock_egress else detect_isp(cfg.isp_url_template, egress, store.log)
    new_state, changed, reason = decide(
        state,
        egress,
        isp,
        cfg.wan1_isp_substrings,
        cfg.wan2_isp_substrings,
        cfg.wan1_prefix_len,
    )
    store.log(f"egress={egress} isp={isp!r} state={state} decision: {reason}")
    detail = {
        "egress": egress,
        "isp": isp,
        "wan1_cidr": new_state.get("wan1_cidr"),
        "wan2_ip": new_state.get("wan2_ip"),
        "changed": changed,
        "dry_run": cfg.dry_run,
    }
    if not changed and not force_apply:
        store.heartbeat(True, detail)
        return detail
    if cfg.enable_oci:
        update_oci(cfg, store, new_state, cfg.dry_run)
    if cfg.enable_ssh:
        update_ssh(cfg, store, new_state, cfg.dry_run)
    if not cfg.enable_oci and not cfg.enable_ssh:
        store.log("WARNING no apply target enabled (OCI/SSH); state only")
    if not cfg.dry_run:
        store.save_state(new_state)
    store.log(
        f"applied wan1={new_state.get('wan1_cidr')} "
        f"wan2={new_state.get('wan2_ip')} dry={cfg.dry_run}"
    )
    store.heartbeat(True, detail)
    return detail


def healthcheck(cfg: Config) -> int:
    """Exit 0 when the heartbeat is fresh (for container HEALTHCHECK)."""
    path = os.path.join(cfg.state_dir, "heartbeat.json")
    try:
        with open(path, encoding="utf-8") as fh:
            heartbeat = json.load(fh)
        age = time.time() - float(heartbeat["epoch"])
    except (OSError, ValueError, KeyError, TypeError):
        return 1
    return 0 if age <= cfg.interval_sec * 2 + 60 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--once", action="store_true", help="run one cycle and exit")
    parser.add_argument("--dry-run", action="store_true", help="detect/decide only")
    parser.add_argument(
        "--force-apply",
        action="store_true",
        help="apply current state even if the egress is unchanged",
    )
    parser.add_argument("--mock-egress", help="pretend this is the egress IP")
    parser.add_argument("--mock-isp", default=None, help="pretend this is the ISP")
    parser.add_argument(
        "--healthcheck", action="store_true", help="check heartbeat freshness"
    )
    args = parser.parse_args(argv)

    cfg = Config()
    if args.healthcheck:
        return healthcheck(cfg)
    if args.dry_run:
        cfg.dry_run = True
    cfg.validate()

    store = Store(cfg.state_dir, cfg.initial_wan1_cidr)
    lock = acquire_lock(cfg.state_dir)
    if lock is None:
        store.log("another instance holds the lock; exiting")
        return 0

    mock_egress = args.mock_egress or cfg.mock_egress
    mock_isp = args.mock_isp if args.mock_isp is not None else cfg.mock_isp

    stopping = False

    def _stop(signum, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    while True:
        try:
            run_cycle(cfg, store, mock_egress, mock_isp, args.force_apply)
        except Exception as exc:
            store.log(f"ERROR cycle failed: {exc}")
            store.heartbeat(False, {"error": str(exc)})
            if args.once:
                return 1
        if args.once or stopping:
            return 0
        # Sleep in short slices so SIGTERM stops the loop promptly.
        deadline = time.time() + cfg.interval_sec
        while not stopping and time.time() < deadline:
            time.sleep(min(1.0, max(0.0, deadline - time.time())))
        if stopping:
            return 0


if __name__ == "__main__":
    sys.exit(main())
