"""Explicit network-block adapter with endpoint safety checks."""
import ipaddress

from guardian.platform_utils import os_name, run_cmd, which

TAG = "holo-guardian"


def _parse(remote, allow_private=False, protected_hosts=()):
    if not isinstance(remote, str) or not remote:
        return None, None
    if remote.startswith("[") and "]" in remote:
        host, rest = remote[1:].split("]", 1)
        port = rest[1:] if rest.startswith(":") else None
    elif remote.count(":") > 1:  # bare IPv6 literal without port
        host, port = remote, None
    else:
        parts = remote.rsplit(":", 1)
        host = parts[0]
        port = parts[1] if len(parts) == 2 and parts[1].isdigit() else None
        if len(parts) == 1:
            host = remote
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None, None
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_link_local:
        return None, None
    if ip.is_private and not allow_private:  # LAN gateway / DNS / NAS: never cut off by default
        return None, None
    if str(ip) in {str(h) for h in protected_hosts}:
        return None, None
    return str(ip), port


def block_network_endpoint(remote, direction="out", allow_private=False, protected_hosts=()):
    host, port = _parse(remote, allow_private, protected_hosts)
    if not host:
        return {"ok": False, "message": "refusing invalid/local/private/protected endpoint", "method": None}
    if direction not in ("out", "in"):
        return {"ok": False, "message": "invalid direction", "method": None}
    system = os_name()
    if system == "linux":
        return _linux(host, port, direction)
    if system == "windows":
        return _windows(host, port, direction)
    if system == "darwin":
        return _darwin(host, port, direction)
    return {"ok": False, "message": f"automatic blocking unsupported on {system}", "method": None}


PF_ANCHOR = "holo-guardian"


def _pf_rule(host, port, direction):
    d = "out" if direction == "out" else "in"
    fam = "inet6" if ":" in host else "inet"
    port_part = f" port {int(port)}" if port else ""
    return f"block drop {d} quick {fam} proto tcp {'to' if d == 'out' else 'from'} {host}{port_part}"


def _darwin(host, port, direction):
    """macOS: rules go into the dedicated pf anchor `holo-guardian`. pf must be enabled and the main ruleset must
    reference the anchor (`anchor "holo-guardian"` in /etc/pf.conf) - otherwise a rule would silently do nothing,
    so in that case the block is refused with an explanation instead of being reported as success."""
    from guardian.platform_utils import is_admin
    if not which("pfctl"):
        return {"ok": False, "message": "pfctl not found", "method": None}
    if not is_admin():
        return {"ok": False, "message": "pfctl needs root", "method": "pf"}
    code, out, err = run_cmd(["pfctl", "-s", "info"])
    if "status: enabled" not in out.lower():
        return {"ok": False, "message": "pf firewall is disabled (enable with `sudo pfctl -e`); refusing to report a no-op block",
                "method": "pf"}
    code, rules, err = run_cmd(["pfctl", "-s", "rules"])
    if f'anchor "{PF_ANCHOR}"' not in rules:
        return {"ok": False, "message": f'add `anchor "{PF_ANCHOR}"` to /etc/pf.conf and reload it (see deploy/README), '
                                        "otherwise the rule would not be evaluated", "method": "pf"}
    rule = _pf_rule(host, port, direction)
    code, current, _ = run_cmd(["pfctl", "-a", PF_ANCHOR, "-s", "rules"])
    lines = [ln.strip() for ln in current.splitlines() if ln.strip()]
    if rule in lines:
        return {"ok": True, "message": "pf rule already present", "method": "pf"}
    code, out, err = run_cmd(["pfctl", "-a", PF_ANCHOR, "-f", "-"], input_text="\n".join(lines + [rule]) + "\n")
    ok = code == 0
    return {"ok": ok, "message": f"pf anchor {PF_ANCHOR}: {rule}" if ok else (err or out or "pfctl failed"), "method": "pf"}


def _ufw_active():
    code, out, _ = run_cmd(["ufw", "status"])
    return code == 0 and "status: active" in out.lower()


def _linux(host, port, direction):
    v6 = ":" in host
    if which("ufw") and _ufw_active():
        cmd = ["ufw", "deny", direction, "to", host]
        if port:
            cmd += ["port", str(port), "proto", "tcp"]
        code, out, err = run_cmd(cmd)
        if code == 0:
            return {"ok": True, "message": f"ufw rule added for {host}:{port or '*'}", "method": "ufw"}
    tool = "ip6tables" if v6 else "iptables"
    if which(tool):
        chain = "OUTPUT" if direction == "out" else "INPUT"
        addrflag = "-d" if direction == "out" else "-s"
        rule = [chain, addrflag, host]
        if port:
            rule += ["-p", "tcp", "--dport" if direction == "out" else "--sport", str(port)]
        rule += ["-m", "comment", "--comment", TAG, "-j", "DROP"]
        code, _, _ = run_cmd([tool, "-C"] + rule)
        if code == 0:
            return {"ok": True, "message": f"{tool} rule already present", "method": tool}
        code, out, err = run_cmd([tool, "-I"] + rule)  # insert first: appended rules lose to earlier ACCEPTs
        if code == 0:
            return {"ok": True, "message": f"{tool} DROP {chain} {host}:{port or '*'}", "method": tool}
        return {"ok": False, "message": err or out or f"{tool} failed (need root?)", "method": tool}
    if which("nft"):
        # nftables: add a named set element + drop rule in a dedicated table/chain when possible
        family = "ip6" if v6 else "ip"
        table, chain = "holo_guardian", "output" if direction == "out" else "input"
        # Ensure table/chain exist (idempotent)
        run_cmd(["nft", "add", "table", family, table])
        hook = "output" if direction == "out" else "input"
        run_cmd(["nft", "add", "chain", family, table, chain, f"{{ type filter hook {hook} priority 0; policy accept; }}"])
        # Prefer port-aware rule when port is known
        if port:
            expr = f'{family} daddr {host} tcp dport {port} drop' if direction == "out" else f'{family} saddr {host} tcp sport {port} drop'
        else:
            expr = f'{family} daddr {host} drop' if direction == "out" else f'{family} saddr {host} drop'
        code, out, err = run_cmd(["nft", "add", "rule", family, table, chain, *expr.split()])
        if code == 0:
            return {"ok": True, "message": f"nft {family} {table}/{chain}: {expr}", "method": "nft"}
        # "already exists" style failures may still mean blocked
        if "exists" in (err or out or "").lower():
            return {"ok": True, "message": f"nft rule already present: {expr}", "method": "nft"}
        return {"ok": False, "message": err or out or "nft failed (need root?)", "method": "nft"}
    return {"ok": False, "message": "no usable active firewall tool (ufw inactive / iptables/nft missing)", "method": None}


def _windows(host, port, direction):
    if not which("netsh"):
        return {"ok": False, "message": "netsh not found", "method": None}
    rule = f"HOLOGuardian_block_{host}_{port or 'any'}"
    cmd = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule}", f"dir={direction}", "action=block",
           f"remoteip={host}"]
    if port:
        cmd += [f"remoteport={port}", "protocol=tcp"]
    code, out, err = run_cmd(cmd)
    return {"ok": code == 0, "message": f"Windows Firewall rule added: {rule}" if code == 0 else (err or out or "netsh failed"),
            "method": "netsh"}


def unblock_network_endpoint(remote, direction="out", allow_private=True):
    """Undo block_network_endpoint (same arguments)."""
    host, port = _parse(remote, allow_private)
    if not host:
        return {"ok": False, "message": "invalid endpoint", "method": None}
    system = os_name()
    if system == "linux":
        if which("ufw") and _ufw_active():
            cmd = ["ufw", "delete", "deny", direction, "to", host]
            if port:
                cmd += ["port", str(port), "proto", "tcp"]
            if run_cmd(cmd)[0] == 0:
                return {"ok": True, "message": "ufw rule removed", "method": "ufw"}
        tool = "ip6tables" if ":" in host else "iptables"
        if which(tool):
            chain = "OUTPUT" if direction == "out" else "INPUT"
            rule = [chain, "-d" if direction == "out" else "-s", host]
            if port:
                rule += ["-p", "tcp", "--dport" if direction == "out" else "--sport", str(port)]
            rule += ["-m", "comment", "--comment", TAG, "-j", "DROP"]
            code, out, err = run_cmd([tool, "-D"] + rule)
            return {"ok": code == 0, "message": "rule removed" if code == 0 else (err or out), "method": tool}
    if system == "darwin" and which("pfctl"):
        rule = _pf_rule(host, port, direction)
        code, current, _ = run_cmd(["pfctl", "-a", PF_ANCHOR, "-s", "rules"])
        keep = [ln.strip() for ln in current.splitlines() if ln.strip() and ln.strip() != rule]
        code, out, err = run_cmd(["pfctl", "-a", PF_ANCHOR, "-f", "-"], input_text="\n".join(keep) + "\n")
        return {"ok": code == 0, "message": "rule removed" if code == 0 else (err or out), "method": "pf"}
    if system == "windows" and which("netsh"):
        code, out, err = run_cmd(["netsh", "advfirewall", "firewall", "delete", "rule",
                                  f"name=HOLOGuardian_block_{host}_{port or 'any'}"])
        return {"ok": code == 0, "message": out or err, "method": "netsh"}
    return {"ok": False, "message": f"unblock unsupported on {system}", "method": None}
