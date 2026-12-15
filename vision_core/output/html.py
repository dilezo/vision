"""Self-contained static HTML dashboard generator (Master-Detail App Shell, zero external deps)."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from vision_core.checks import MODULE_DESCRIPTIONS
from vision_core.installer import get_install_guidance
from vision_core.models import CheckResult, Finding, Report, Severity

_SEV_COLORS = {
    Severity.CRITICAL: "#C81E1E",
    Severity.HIGH: "#E03616",
    Severity.MEDIUM: "#B45309",
    Severity.LOW: "#0F766E",
    Severity.INFO: "#1D4ED8",
    Severity.NOT_INSTALLED: "#6D28D9",
    Severity.OK: "#15803D",
}

_ACTION_SEVS = {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW}


def _pct_color(pct: float) -> str:
    if pct >= 90:
        return "#C81E1E"
    if pct >= 80:
        return "#E03616"
    if pct >= 65:
        return "#B45309"
    return "#15803D"


def _progress_bar(pct: float, label: str = "") -> str:
    clamped = max(0.0, min(100.0, float(pct)))
    color = _pct_color(clamped)
    txt = html.escape(label) if label else f"{clamped:.1f}%"
    return (
        "<div class='prog-wrap'>"
        f"<div class='progress-bar'><div class='progress-fill' style='width:{clamped:.1f}%;background:{color};'></div></div>"
        f"<span class='prog-lbl' style='color:{color};'>{txt}</span>"
        "</div>"
    )


def _metric_tile(label: str, value: str, accent: str = "#111111") -> str:
    return (
        "<div class='m-tile'>"
        f"<div class='m-lbl'>{html.escape(label)}</div>"
        f"<div class='m-val' style='color:{accent};'>{html.escape(value)}</div>"
        "</div>"
    )


def _render_finding_card(f: Finding, extra_class: str) -> str:
    fc = _SEV_COLORS.get(f.severity, "#55524B")
    tags = getattr(f, "mitre", None) or []
    mitre_attr = html.escape(" ".join(str(t) for t in tags).lower())
    mitre_html = "".join(f"<span class='mitre-tag'>{html.escape(str(t))}</span>" for t in tags)
    detail_html = f"<pre class='detail'>{html.escape(f.detail)}</pre>" if f.detail else ""
    rem_html = (
        f"<div class='fix-box'><strong>Fix:</strong> {html.escape(f.remediation)}</div>"
        if f.remediation
        else ""
    )
    install_html = ""
    if f.severity == Severity.NOT_INSTALLED:
        guide = get_install_guidance(f)
        if guide:
            i_parts: list[str] = []
            if guide.get("install_cmd_str"):
                i_parts.append(f"<div><strong>Install command:</strong> <code>{html.escape(guide['install_cmd_str'])}</code></div>")
            if guide.get("official_url"):
                url = html.escape(guide["official_url"])
                i_parts.append(f"<div><strong>Official guide:</strong> <a href='{url}' target='_blank' rel='noopener noreferrer'>{url}</a></div>")
            if guide.get("note"):
                i_parts.append(f"<div class='muted'>{html.escape(guide['note'])}</div>")
            i_parts.append(f"<div><strong>Interactive installer:</strong> <code>{html.escape(guide['quick_cmd'])}</code></div>")
            install_html = f"<div class='install-box'>{''.join(i_parts)}</div>"
    return (
        f"<div class='card {extra_class}' style='border-left:4px solid {fc};' "
        f"data-sev='{html.escape(f.severity)}' data-cat='{html.escape(f.category)}' data-mitre='{mitre_attr}'>"
        f"<div class='f-head'>"
        f"<span class='badge' style='background:{fc}22;color:{fc};border:1px solid {fc}55'>{html.escape(f.severity)}</span>"
        f"<span class='cat-tag'>{html.escape(f.category)}</span>"
        f"<span class='f-title'>{html.escape(f.title)}</span>"
        f"{mitre_html}"
        f"</div>"
        f"{detail_html}"
        f"{rem_html}"
        f"{install_html}"
        f"</div>"
    )


def _render_system_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    disks = meta.get("disks", []) or []
    tiles = [
        _metric_tile("Python", str(meta.get("python_version", "n/a"))),
    ]
    if "windows_build" in meta:
        tiles.append(_metric_tile("Windows Build", str(meta["windows_build"])))
    if "os_id" in meta:
        tiles.append(_metric_tile("Distro", f"{meta['os_id']} {meta.get('os_version_id', '')}".strip()))
    if "os_eol_date" in meta:
        tiles.append(_metric_tile("EOL Date", str(meta["os_eol_date"])))

    disks_html = ""
    if disks:
        rows = "".join(
            f"<tr><td><code>{html.escape(str(d.get('mount', '')))}</code></td>"
            f"<td style='min-width:170px;'>{_progress_bar(float(d.get('used_percent', 0)))}</td>"
            f"<td>{d.get('free_gb', 0)} GB</td>"
            f"<td>{d.get('total_gb', 0)} GB</td></tr>"
            for d in disks
        )
        disks_html = (
            "<table><thead><tr><th>Mount</th><th>Usage</th><th>Free</th><th>Total</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    return f"<div class='m-grid'>{''.join(tiles)}</div>{disks_html}"


def _render_storage_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    ram = meta.get("ram") or {}
    tiles = []
    ram_bar = ""
    if ram:
        used_pct = float(ram.get("used_percent", 0))
        ram_bar = (
            "<div class='sub-block'>"
            "<div class='sub-lbl'>Physical Memory (RAM)</div>"
            + _progress_bar(used_pct, f"{used_pct:.1f}% ({ram.get('avail_gb', 0)} GB free / {ram.get('total_gb', 0)} GB)")
            + "</div>"
        )
    if "swap_used_percent" in ram:
        tiles.append(_metric_tile("Swap Used", f"{ram['swap_used_percent']}%"))
    if "root_inode_used_percent" in meta:
        ipct = float(meta["root_inode_used_percent"])
        tiles.append(_metric_tile("Root Inodes", f"{ipct}%", _pct_color(ipct)))
    if "loadavg_1m_5m_15m" in meta:
        la = meta["loadavg_1m_5m_15m"]
        tiles.append(_metric_tile("Load Avg (1/5/15m)", f"{la[0]} / {la[1]} / {la[2]}"))
    if "oom_kills_recent" in meta:
        oom = int(meta["oom_kills_recent"])
        tiles.append(_metric_tile("OOM Kills (24h)", str(oom), "#C81E1E" if oom else "#15803D"))

    tiles_html = f"<div class='m-grid'>{''.join(tiles)}</div>" if tiles else ""
    return f"{ram_bar}{tiles_html}"


def _render_network_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    exposed = meta.get("exposed_details", []) or []
    fw_rules = meta.get("firewall_open_rules", []) or []
    req_review = int(meta.get("unexpected_count", 0) or 0)
    tiles = [
        _metric_tile("Listening Sockets", str(meta.get("total_listeners", 0))),
        _metric_tile("Non-Loopback Ports", str(len(exposed)), "#1D4ED8" if exposed else "#15803D"),
        _metric_tile("Requiring Review", str(req_review), "#E03616" if req_review else "#15803D"),
    ]
    if "firewall_open_count" in meta or fw_rules:
        fw_cnt = int(meta.get("firewall_open_count", len(fw_rules)))
        tiles.append(_metric_tile("Firewall Open Rules", str(fw_cnt)))
    if "windows_inbound_allow_rules" in meta:
        tiles.append(_metric_tile("Inbound Allow Rules", str(meta["windows_inbound_allow_rules"])))
    if "vpn_count" in meta or meta.get("vpn_tunnels"):
        vpn_cnt = int(meta.get("vpn_count", len(meta.get("vpn_tunnels", []) or [])) or 0)
        tiles.append(_metric_tile("Active VPNs", str(vpn_cnt), "#15803D" if vpn_cnt else "#55524B"))
    if "outbound_shell_count" in meta:
        sh_cnt = int(meta.get("outbound_shell_count", 0) or 0)
        tiles.append(_metric_tile("Shell Outbound", str(sh_cnt), "#C81E1E" if sh_cnt > 0 else "#15803D"))
    outbound_conns = meta.get("outbound_connections", []) or []
    if "outbound_count" in meta or outbound_conns:
        out_cnt = int(meta.get("outbound_count", len(outbound_conns)) or 0)
        tiles.append(_metric_tile("Outbound Conns", str(out_cnt), "#1D4ED8" if out_cnt > 0 else "#55524B"))
    if "outbound_policy" in meta:
        out_pol = str(meta.get("outbound_policy") or "Unknown")
        pol_accent = "#15803D" if out_pol == "Block" else ("#1D4ED8" if out_pol == "Allow" else "#55524B")
        tiles.append(_metric_tile("Outbound Policy", out_pol, pol_accent))
    w = meta.get("wireless")
    if isinstance(w, dict):
        ins_w = len(w.get("insecure_wifi") or [])
        bt_st = w.get("bluetooth_state") or "n/a"
        bt_disc = bool(w.get("bluetooth_discoverable"))
        tiles.append(
            _metric_tile(
                "Wi-Fi / BT",
                f"{w.get('wifi_profiles_count', 0)} Wi-Fi ({ins_w} open/WEP) | BT: {'Discoverable' if bt_disc else bt_st}",
                "#E03616" if ins_w > 0 else ("#B45309" if bt_disc else "#15803D"),
            )
        )

    parts = [f"<div class='m-grid'>{''.join(tiles)}</div>"]
    if not exposed:
        parts.append("<p class='muted'>No non-loopback listening sockets detected.</p>")
    else:
        policy_colors = {
            "Whitelisted": "#15803D",
            "Firewall Blocked": "#0F766E",
            "Unknown (Need Admin)": "#55524B",
            "Local Scope": "#1D4ED8",
            "Local Discovery": "#1D4ED8",
            "OS Ephemeral": "#55524B",
            "OS Core": "#1D4ED8",
            "OS Required (DHCP)": "#1D4ED8",
            "Review (Hardening)": "#B45309",
            "Review (Desktop)": "#B45309",
            "Private / Domain only": "#B45309",
            "Open on LAN (Private)": "#B45309",
            "Firewall OPEN": "#C81E1E",
            "Exposed": "#E03616",
        }
        rows = []
        for item in exposed:
            pol = str(item.get("policy") or ("Whitelisted" if item.get("whitelisted") else "Exposed"))
            role = str(item.get("role") or item.get("scope") or "Listener")
            pc = policy_colors.get(pol, "#E03616")
            badge = f"<span class='badge' style='background:{pc}22;color:{pc};border:1px solid {pc}55'>{html.escape(pol)}</span>"
            rows.append(
                f"<tr>"
                f"<td><code>{html.escape(str(item.get('proto', '')).upper())}/{html.escape(str(item.get('port', '')))}</code></td>"
                f"<td><code>{html.escape(str(item.get('addr', '')))}</code></td>"
                f"<td>{html.escape(str(item.get('proc', '') or 'unknown'))}</td>"
                f"<td class='muted'>{html.escape(role)}</td>"
                f"<td>{badge}</td>"
                f"</tr>"
            )
        parts.append(
            "<div class='svc-head'><strong>Non-Loopback Listening Sockets</strong></div>"
            "<div class='tbl-scroll'>"
            "<table><thead><tr><th>Port</th><th>Bind Address</th><th>Process</th><th>Role / Scope</th><th>Status</th></tr></thead>"
            f"<tbody>{rows_html(rows)}</tbody></table></div>"
        )

    if fw_rules:
        fw_rows = []
        for r in fw_rules:
            status_lbl = str(r.get("effective_status") or "Open")
            if status_lbl == "Whitelisted":
                sc = "#15803D"
            elif status_lbl == "OS Required (DHCP)":
                sc = "#1D4ED8"
            elif status_lbl == "Blocked (overridden)":
                sc = "#55524B"
            elif status_lbl == "Open (Zero-Trust Optional)":
                sc = "#0F766E"
            else:
                sc = "#B45309"
            badge = f"<span class='badge' style='background:{sc}22;color:{sc};border:1px solid {sc}55'>{html.escape(status_lbl)}</span>"
            fw_rows.append(
                f"<tr>"
                f"<td><code>{html.escape(str(r.get('target', '')))}</code></td>"
                f"<td>{html.escape(str(r.get('action', '')))}</td>"
                f"<td class='muted'>{html.escape(str(r.get('source', '')))}</td>"
                f"<td>{badge}</td>"
                f"</tr>"
            )
        parts.append(
            "<div class='svc-head'><strong>Firewall Inbound Allow Rules</strong></div>"
            "<div class='tbl-scroll'>"
            "<table><thead><tr><th>Port / Target</th><th>Action</th><th>Source / Rule</th><th>Status</th></tr></thead>"
            f"<tbody>{rows_html(fw_rows)}</tbody></table></div>"
        )

    vpn_tunnels = meta.get("vpn_tunnels", []) or []
    if vpn_tunnels:
        vpn_rows = []
        for t in vpn_tunnels:
            ips = ", ".join(str(x) for x in (t.get("ips") or [])) or "n/a"
            dns = ", ".join(str(x) for x in (t.get("dns") or [])) or "n/a"
            vpn_rows.append(
                f"<tr>"
                f"<td><strong>{html.escape(str(t.get('provider', 'VPN')))}</strong></td>"
                f"<td><code>{html.escape(str(t.get('interface') or t.get('name') or ''))}</code></td>"
                f"<td><code>{html.escape(ips)}</code></td>"
                f"<td class='muted'><code>{html.escape(dns)}</code></td>"
                f"</tr>"
            )
        parts.append(
            "<div class='svc-head'><strong>Active VPN Tunnels &amp; Interfaces</strong></div>"
            "<div class='tbl-scroll'>"
            "<table><thead><tr><th>Provider</th><th>Interface</th><th>IP(s)</th><th>DNS</th></tr></thead>"
            f"<tbody>{rows_html(vpn_rows)}</tbody></table></div>"
        )

    if outbound_conns:
        out_status_colors = {
            "Reverse Shell": "#C81E1E",
            "C2 Port": "#C81E1E",
            "Temp Binary": "#E03616",
            "Non-Standard Port": "#0F766E",
            "Whitelisted": "#15803D",
        }
        max_out_rows = 60
        out_rows = []
        for conn in outbound_conns[:max_out_rows]:
            proc = str(conn.get("process") or conn.get("proc") or conn.get("exe") or "unknown")
            pid = str(conn.get("pid") or "").strip()
            proc_html = (
                f"{html.escape(proc)} <span class='muted'>(pid:{html.escape(pid)})</span>"
                if pid and f"pid:{pid}" not in proc
                else html.escape(proc)
            )
            remote = str(conn.get("remote") or conn.get("remote_endpoint") or conn.get("remote_ip") or "")
            port_val = conn.get("port") if conn.get("port") is not None else conn.get("remote_port")
            if port_val is None and ":" in remote:
                tail = remote.rsplit(":", 1)[-1]
                if tail.isdigit():
                    port_val = tail
            port_str = str(port_val) if port_val is not None else ""
            status_lbl = str(conn.get("status") or conn.get("classification") or "Whitelisted")
            sc = out_status_colors.get(status_lbl, "#55524B")
            badge = f"<span class='badge' style='background:{sc}22;color:{sc};border:1px solid {sc}55'>{html.escape(status_lbl)}</span>"
            out_rows.append(
                f"<tr>"
                f"<td>{proc_html}</td>"
                f"<td><code>{html.escape(remote)}</code></td>"
                f"<td><code>{html.escape(port_str)}</code></td>"
                f"<td>{badge}</td>"
                f"</tr>"
            )
        parts.append(
            "<div class='svc-head'><strong>Active Outbound Connections (ESTABLISHED)</strong></div>"
            "<div class='tbl-scroll'>"
            "<table><thead><tr><th>Process</th><th>Remote Endpoint</th><th>Port</th><th>Status</th></tr></thead>"
            f"<tbody>{rows_html(out_rows)}</tbody></table></div>"
        )
        if len(outbound_conns) > max_out_rows:
            parts.append(f"<p class='muted'>Showing first {max_out_rows} of {len(outbound_conns)} outbound connections.</p>")

    return "".join(parts)


def rows_html(rows: list[str]) -> str:
    return "".join(rows)


def _sig_badge(sig: str) -> str:
    colors = {
        "Signed": "#15803D",
        "Package-Signed": "#15803D",
        "Package-Managed": "#15803D",
        "Allowlisted": "#0F766E",
        "OS / Std": "#1D4ED8",
        "Tampered": "#C81E1E",
        "World-Writable": "#C81E1E",
        "Unsigned": "#B45309",
        "Unmanaged": "#B45309",
        "Untrusted": "#E03616",
        "Missing": "#55524B",
        "Unchecked": "#55524B",
    }
    c = colors.get(sig, "#55524B")
    return f"<span class='badge' style='background:{c}22;color:{c};border:1px solid {c}55'>{html.escape(sig)}</span>"


def _render_persistence_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    services = meta.get("startup_services", []) or []
    autoruns = meta.get("autorun_entries", []) or []
    tp_count = int(meta.get("third_party_startup_services_count", 0) or 0)

    tiles = [
        _metric_tile("Auto-Start Services", str(meta.get("startup_services_count", len(services)))),
    ]
    if tp_count or "third_party_startup_services_count" in meta:
        tiles.append(_metric_tile("3rd-Party Services", str(tp_count), "#B45309" if tp_count else "#15803D"))
    if "unsigned_services_count" in meta:
        us = int(meta["unsigned_services_count"])
        tiles.append(_metric_tile("Unsigned Services", str(us), "#E03616" if us else "#15803D"))
    if "unquoted_services_count" in meta:
        uq = int(meta["unquoted_services_count"])
        tiles.append(_metric_tile("Unquoted Paths", str(uq), "#B45309" if uq else "#15803D"))
    if "run_keys_count" in meta:
        tiles.append(_metric_tile("Run / RunOnce Keys", str(meta["run_keys_count"])))
    if "custom_schtasks_count" in meta:
        tiles.append(_metric_tile("Custom Tasks", str(meta["custom_schtasks_count"])))
    if "local_admins_count" in meta:
        tiles.append(_metric_tile("Local Admins", str(meta["local_admins_count"])))
    if "sudo_members_count" in meta:
        tiles.append(_metric_tile("Sudo/Wheel Users", str(meta["sudo_members_count"])))
    if "ssh_authorized_keys_count" in meta:
        tiles.append(_metric_tile("SSH Keys", str(meta["ssh_authorized_keys_count"])))

    parts = [f"<div class='m-grid'>{''.join(tiles)}</div>"]
    if not services:
        parts.append("<p class='muted'>No startup services inventory collected on this run.</p>")
    else:
        rows = []
        for svc in services:
            name = str(svc.get("name", ""))
            detail = str(svc.get("detail", ""))
            is_tp = bool(svc.get("third_party", False))
            sig = str(svc.get("signature") or ("Unchecked" if is_tp else "OS / Std"))
            badge = (
                "<span class='badge' style='background:#B4530922;color:#B45309;border:1px solid #B4530955'>3rd-party</span>"
                if is_tp
                else "<span class='badge' style='background:#1D4ED822;color:#1D4ED8;border:1px solid #1D4ED855'>OS / Std</span>"
            )
            rows.append(
                f"<tr class='svc-row' data-tp='{'1' if is_tp else '0'}' data-search='{html.escape((name + ' ' + detail + ' ' + sig).lower())}'>"
                f"<td><strong>{html.escape(name)}</strong></td>"
                f"<td>{badge}</td>"
                f"<td>{_sig_badge(sig)}</td>"
                f"<td class='muted' style='word-break:break-all;'>{html.escape(detail)}</td>"
                f"</tr>"
            )

        tp_toggle = (
            "<label class='chk-lbl'><input type='checkbox' id='svc-tp-only' onchange='filterServices()'> Third-party only</label>"
            if tp_count
            else ""
        )
        parts.append(
            "<div class='svc-toolbar'>"
            "<input type='text' id='svc-search' placeholder='Search startup services by name, signature or binary path...' oninput='filterServices()'>"
            + tp_toggle
            + "</div>"
            "<div class='tbl-scroll'>"
            "<table><thead><tr><th>Service</th><th>Origin</th><th>Signature</th><th>Binary / State</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
            "</div>"
        )

    if autoruns:
        ar_rows = []
        for ar in autoruns:
            ar_rows.append(
                f"<tr>"
                f"<td><strong>{html.escape(str(ar.get('name', '')))}</strong></td>"
                f"<td><code>{html.escape(str(ar.get('location', '')))}</code></td>"
                f"<td>{_sig_badge(str(ar.get('signature', 'Unchecked')))}</td>"
                f"<td class='muted' style='word-break:break-all;'>{html.escape(str(ar.get('command', '')))}</td>"
                f"</tr>"
            )
        parts.append(
            "<div class='svc-head'><strong>Registry Autoruns (Run / RunOnce)</strong></div>"
            "<div class='tbl-scroll'>"
            "<table><thead><tr><th>Entry</th><th>Location</th><th>Signature</th><th>Command</th></tr></thead>"
            f"<tbody>{''.join(ar_rows)}</tbody></table></div>"
        )

    return "".join(parts)


def _render_updates_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    reboot = bool(meta.get("reboot_required"))
    tiles = [
        _metric_tile("Reboot Required", "YES" if reboot else "No", "#B45309" if reboot else "#15803D"),
    ]
    if "latest_hotfix_age_days" in meta:
        age = int(meta["latest_hotfix_age_days"])
        tiles.append(_metric_tile("Latest HotFix Age", f"{age}d", "#B45309" if age > 45 else "#15803D"))
    if "winget_upgradable_count" in meta:
        wc = int(meta["winget_upgradable_count"])
        tiles.append(_metric_tile("Winget Upgrades", str(wc), "#0F766E" if wc else "#15803D"))
    if "pending_total" in meta:
        pt = int(meta["pending_total"])
        tiles.append(_metric_tile("Pending Packages", str(pt), "#B45309" if pt else "#15803D"))
    if "pending_security" in meta:
        ps = int(meta["pending_security"])
        tiles.append(_metric_tile("Security Updates", str(ps), "#E03616" if ps else "#15803D"))
    if "macos_pending_updates" in meta:
        mp = int(meta["macos_pending_updates"])
        tiles.append(_metric_tile("macOS Updates", str(mp), "#E03616" if mp else "#15803D"))
    if "brew_outdated_count" in meta:
        bc = int(meta["brew_outdated_count"])
        tiles.append(_metric_tile("Homebrew Outdated", str(bc), "#0F766E" if bc else "#15803D"))

    tiles_html = f"<div class='m-grid'>{''.join(tiles)}</div>" if tiles else ""
    hotfixes = meta.get("recent_hotfixes", []) or []
    hf_html = ""
    if hotfixes:
        rows = "".join(
            f"<tr><td><code>{html.escape(str(h.get('HotFixID', '')))}</code></td>"
            f"<td>{html.escape(str(h.get('Description', '')))}</td>"
            f"<td>{html.escape(str(h.get('InstalledOn', '')))}</td></tr>"
            for h in hotfixes
        )
        hf_html = (
            "<table><thead><tr><th>HotFix ID</th><th>Description</th><th>Installed On</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    return f"{tiles_html}{hf_html}"


def _render_crypto_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    ssh_ver = meta.get("ssh_major_minor") or ("absent" if not meta.get("ssh_version") else "detected")
    ssh_color = "#B45309" if (meta.get("ssh_major_minor") and tuple(map(int, str(meta["ssh_major_minor"]).split("."))) < (9, 8)) else "#15803D"
    if not meta.get("ssh_version"):
        ssh_color = "#55524B"

    tiles = [
        _metric_tile("OpenSSH Client", str(ssh_ver), ssh_color),
        _metric_tile("SSH Server (sshd)", "Installed" if meta.get("sshd_installed") else "Not installed", "#1D4ED8" if meta.get("sshd_installed") else "#55524B"),
        _metric_tile("OpenSSL CLI", str(meta.get("openssl_version") or "Not installed")),
        _metric_tile("Python SSL", str(meta.get("python_ssl_version", "n/a"))),
        _metric_tile("Local Certs Checked", str(meta.get("local_certs_checked", 0))),
        _metric_tile("TLS Targets", str(meta.get("tls_targets_count", 0))),
    ]
    priv_keys = meta.get("local_private_keys", []) or []
    if priv_keys or "local_private_keys" in meta:
        unenc = int(meta.get("unencrypted_keys_count", 0) or 0)
        tiles.append(_metric_tile("Local Private Keys", str(len(priv_keys))))
        tiles.append(_metric_tile("Unencrypted Keys", str(unenc), "#B45309" if unenc else "#15803D"))
    tls_policy = meta.get("tls_policy")
    if isinstance(tls_policy, dict):
        legacy = bool(tls_policy.get("legacy_enabled"))
        tls_val = "Legacy Enabled" if legacy else str(tls_policy.get("policy_name") or "Hardened")
        if tls_policy.get("fips_enabled"):
            tls_val += " (FIPS)"
        tiles.append(_metric_tile("OS TLS Policy", tls_val, "#E03616" if legacy else "#15803D"))
    if "gpg_secret_keys_count" in meta and meta["gpg_secret_keys_count"] is not None:
        tiles.append(_metric_tile("GPG Secret Keys", str(meta["gpg_secret_keys_count"])))
    full_ssh = f"<div class='meta-row'><span><strong>SSH Banner:</strong> <code>{html.escape(str(meta['ssh_version']))}</code></span></div>" if meta.get("ssh_version") else ""

    pqc_entries = meta.get("pqc_posture", []) or []
    pqc_html = ""
    if pqc_entries:
        pqc_colors = {
            "HYBRID ENFORCED": "#15803D",
            "HYBRID": "#0F766E",
            "CLASSICAL": "#B45309",
        }
        pqc_rows = []
        for entry in pqc_entries:
            mode = str(entry.get("mode", "UNKNOWN"))
            mc = pqc_colors.get(mode, "#55524B")
            pqc_rows.append(
                f"<tr><td><code>{html.escape(str(entry.get('target', '')))}</code></td>"
                f"<td>{html.escape(str(entry.get('protocol', '')))}</td>"
                f"<td><span class='badge' style='background:{mc}22;color:{mc};border:1px solid {mc}55'>{html.escape(mode)}</span></td></tr>"
            )
        pqc_html = (
            "<div class='svc-head'><strong>Post-Quantum Cryptography (PQC) Posture</strong></div>"
            "<table><thead><tr><th>Target</th><th>Protocol</th><th>PQC Mode</th></tr></thead>"
            f"<tbody>{''.join(pqc_rows)}</tbody></table>"
        )

    keys_html = ""
    if priv_keys:
        k_colors = {"Encrypted": "#15803D", "Server TLS": "#1D4ED8", "Unencrypted": "#B45309"}
        k_rows = []
        for k in priv_keys:
            kst = str(k.get("status", "Unencrypted"))
            kc = k_colors.get(kst, "#55524B")
            k_rows.append(
                f"<tr><td><strong>{html.escape(str(k.get('name', '')))}</strong></td>"
                f"<td>{html.escape(str(k.get('key_type', '')))}</td>"
                f"<td><span class='badge' style='background:{kc}22;color:{kc};border:1px solid {kc}55'>{html.escape(kst)}</span></td>"
                f"<td class='muted' style='word-break:break-all;'>{html.escape(str(k.get('path', '')))}</td></tr>"
            )
        keys_html = (
            "<div class='svc-head'><strong>Local SSH &amp; Private Keys</strong></div>"
            "<div class='tbl-scroll'>"
            "<table><thead><tr><th>Key File</th><th>Type</th><th>Protection</th><th>Path</th></tr></thead>"
            f"<tbody>{''.join(k_rows)}</tbody></table></div>"
        )

    return f"<div class='m-grid'>{''.join(tiles)}</div>{full_ssh}{pqc_html}{keys_html}"


def _render_hardening_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    tiles = []
    if "uac_enable_lua" in meta:
        uac_ok = meta["uac_enable_lua"] == 1
        tiles.append(_metric_tile("UAC (EnableLUA)", "Enabled" if uac_ok else f"Disabled ({meta['uac_enable_lua']})", "#15803D" if uac_ok else "#E03616"))
    if "rdp_disabled" in meta:
        rdp_off = bool(meta["rdp_disabled"])
        tiles.append(_metric_tile("RDP", "Disabled" if rdp_off else "Enabled", "#15803D" if rdp_off else "#B45309"))
    if "smbv1_enabled" in meta:
        smb_bad = bool(meta["smbv1_enabled"])
        tiles.append(_metric_tile("SMBv1", "ENABLED" if smb_bad else "Disabled", "#E03616" if smb_bad else "#15803D"))
    if "lsa_run_as_ppl" in meta:
        ppl_ok = meta["lsa_run_as_ppl"] in {1, 2}
        tiles.append(_metric_tile("LSA RunAsPPL", "Enabled" if ppl_ok else "Off", "#15803D" if ppl_ok else "#1D4ED8"))
    if "secure_boot_enabled" in meta:
        sb_ok = bool(meta["secure_boot_enabled"])
        tiles.append(_metric_tile("Secure Boot", "Enabled" if sb_ok else "Disabled", "#15803D" if sb_ok else "#B45309"))
    if "hvci_enabled" in meta:
        hv_ok = bool(meta["hvci_enabled"])
        tiles.append(_metric_tile("HVCI (Memory Integrity)", "Enabled" if hv_ok else "Disabled", "#15803D" if hv_ok else "#0F766E"))
    if "bitlocker_c" in meta:
        bl = str(meta["bitlocker_c"])
        bl_color = "#15803D" if bl == "On" else ("#B45309" if bl == "Off" else "#55524B")
        tiles.append(_metric_tile("BitLocker (C:)", bl, bl_color))
    if "luks_detected" in meta:
        lk = bool(meta["luks_detected"])
        tiles.append(_metric_tile("LUKS Encryption", "Detected" if lk else "Not detected", "#15803D" if lk else "#55524B"))
    if "filevault_enabled" in meta:
        fv = bool(meta["filevault_enabled"])
        tiles.append(_metric_tile("FileVault", "On" if fv else "Off", "#15803D" if fv else "#E03616"))
    if "sip_enabled" in meta:
        sip = bool(meta["sip_enabled"])
        tiles.append(_metric_tile("SIP", "Enabled" if sip else "DISABLED", "#15803D" if sip else "#C81E1E"))
    if "gatekeeper_enabled" in meta:
        gk = bool(meta["gatekeeper_enabled"])
        tiles.append(_metric_tile("Gatekeeper", "Enabled" if gk else "Disabled", "#15803D" if gk else "#E03616"))
    if "auto_updates_enabled" in meta:
        au = bool(meta["auto_updates_enabled"])
        tiles.append(_metric_tile("Auto Updates", "Enabled" if au else "Off", "#15803D" if au else "#B45309"))
    if "guest_account_enabled" in meta:
        ga = bool(meta["guest_account_enabled"])
        tiles.append(_metric_tile("Guest Account", "ENABLED" if ga else "Disabled", "#E03616" if ga else "#15803D"))
    for k, v in (meta.get("sysctls") or {}).items():
        tiles.append(_metric_tile(k, str(v)))
    if "lynis_hardening_index" in meta:
        tiles.append(_metric_tile("Lynis Index", str(meta["lynis_hardening_index"])))
    boot = meta.get("boot")
    if isinstance(boot, dict) and boot:
        if boot.get("boot_mode"):
            bm = str(boot["boot_mode"])
            is_uefi = "uefi" in bm.lower()
            bm_label = "UEFI" if is_uefi else ("Legacy BIOS" if "legacy" in bm.lower() else bm)
            tiles.append(_metric_tile("Boot Mode", bm_label, "#15803D" if is_uefi else "#B45309"))
        if "tpm_present" in boot:
            tpm_present = bool(boot["tpm_present"])
            if not tpm_present:
                tpm_val, tpm_col = "Absent", "#B45309"
            elif "tpm_ready" in boot:
                tpm_ready = bool(boot["tpm_ready"])
                tpm_val = "Ready" if tpm_ready else "Not Ready"
                tpm_col = "#15803D" if tpm_ready else "#B45309"
            else:
                tpm_val, tpm_col = "Present", "#15803D"
            tiles.append(_metric_tile("TPM 2.0", tpm_val, tpm_col))
        if boot.get("kernel_lockdown"):
            ld = str(boot["kernel_lockdown"])
            ld_low = ld.lower()
            ld_col = "#15803D" if ld_low in {"integrity", "confidentiality"} else ("#B45309" if ld_low == "none" else "#55524B")
            tiles.append(_metric_tile("Kernel Lockdown", ld, ld_col))
    partitions = meta.get("partitions")
    if isinstance(partitions, dict) and partitions:
        total = int(partitions.get("count", partitions.get("total", 0)) or 0)
        hidden = int(partitions.get("hidden_count", partitions.get("hidden", 0)) or 0)
        tiles.append(_metric_tile("Partitions", f"{total} ({hidden} hidden)"))
    gov = meta.get("governance")
    if isinstance(gov, dict) and gov:
        gov_modes: list[str] = []
        if gov.get("DomainJoined") or gov.get("domain_joined"):
            gov_modes.append("Domain")
        if gov.get("AzureAdJoined") or gov.get("entra_joined"):
            gov_modes.append("Entra ID")
        if gov.get("MDMUrl") or gov.get("EnterpriseJoined") or gov.get("mdm_enrolled") or gov.get("mgmt_agents"):
            gov_modes.append("MDM")
        if not gov_modes and gov.get("WorkplaceJoined"):
            gov_modes.append("Workplace")
        gov_val = " + ".join(gov_modes) if gov_modes else (str(gov["join_mode"]) if gov.get("join_mode") else "Workgroup")
        gov_col = "#1D4ED8" if gov_modes else "#55524B"
        tiles.append(_metric_tile("Governance", gov_val, gov_col))
    scanners = meta.get("compliance_scanners")
    if isinstance(scanners, dict) and scanners:
        display_names = {
            "lynis": "Lynis",
            "hardeningkitty": "HardeningKitty",
            "openscap": "OpenSCAP",
            "pingcastle": "PingCastle",
        }
        active_scanners: list[str] = []
        for skey, sval in scanners.items():
            sname = display_names.get(str(skey).lower(), str(skey))
            if isinstance(sval, bool):
                if sval:
                    active_scanners.append(sname)
            elif isinstance(sval, dict):
                status_low = str(sval.get("status", "")).strip().lower()
                is_active = bool(
                    sval.get("ran")
                    or sval.get("executed")
                    or sval.get("active")
                    or sval.get("enabled")
                    or status_low in {"ran", "active", "completed", "ok", "passed", "executed"}
                )
                if is_active:
                    score = sval.get("score") if sval.get("score") is not None else sval.get("index", sval.get("hardening_index"))
                    active_scanners.append(f"{sname} ({score})" if score is not None else sname)
            elif isinstance(sval, str):
                low = sval.strip().lower()
                if low and low not in {
                    "false", "no", "none", "absent", "not installed", "not_installed",
                    "not run", "not_run", "unavailable", "skipped", "inactive", "disabled",
                }:
                    if low in {"true", "yes", "ran", "active", "ok", "completed", "executed"}:
                        active_scanners.append(sname)
                    else:
                        active_scanners.append(f"{sname}: {sval.strip()}")
        scan_str = ", ".join(active_scanners) if active_scanners else "None"
        scan_col = "#15803D" if active_scanners else "#55524B"
        tiles.append(_metric_tile("Compliance Scanners", scan_str, scan_col))
    dlp = meta.get("dlp")
    if isinstance(dlp, dict):
        shares_cnt = int(dlp.get("shares_count", 0) or 0)
        exposed_cnt = int(dlp.get("exposed_sensitive_count", 0) or 0)
        usb_txt = (
            "Restricted"
            if dlp.get("usb_storage_restricted")
            else ("Allowed" if dlp.get("usb_storage_restricted") is False else "N/A")
        )
        dlp_col = "#B45309" if (shares_cnt > 0 or exposed_cnt > 0) else "#15803D"
        tiles.append(
            _metric_tile(
                "DLP Posture",
                f"Shares: {dlp.get('shares_count', 0)} | Exposed: {dlp.get('exposed_sensitive_count', 0)} | USB: {usb_txt}",
                dlp_col,
            )
        )
    mac = meta.get("mac_status")
    if isinstance(mac, dict):
        engine = str(mac.get("engine") or "Unknown")
        mode = str(mac.get("mode") or "unknown")
        enforcing = bool(mac.get("enforcing")) if "enforcing" in mac else mode.lower() == "enforcing"
        tiles.append(
            _metric_tile(
                "MAC (AppArmor/SELinux)",
                f"{engine} ({mode})",
                "#15803D" if enforcing else "#B45309",
            )
        )
    debloat = meta.get("debloat")
    if isinstance(debloat, dict):
        needs_debloat = bool(debloat.get("needs_debloat"))
        tiles.append(
            _metric_tile(
                "Telemetry / Debloat",
                "Unhardened" if needs_debloat else "Clean",
                "#0F766E" if needs_debloat else "#15803D",
            )
        )
    dh = meta.get("defender_hardening")
    if isinstance(dh, dict):
        excl_cnt = len(dh.get("exclusions") or [])
        tamper = dh.get("tamper_protected")
        tamper_str = "On" if tamper else ("OFF" if tamper is False else "N/A")
        dh_col = "#E03616" if (tamper is False or excl_cnt > 0) else "#15803D"
        tiles.append(
            _metric_tile(
                "Defender ASR / Excl.",
                f"Excl: {excl_cnt} | Tamper: {tamper_str}",
                dh_col,
            )
        )
        if dh.get("wdac_status") or dh.get("controlled_folder_access"):
            tiles.append(
                _metric_tile(
                    "WDAC / CFA",
                    f"{dh.get('wdac_status') or 'N/A'} / {dh.get('controlled_folder_access') or 'N/A'}",
                )
            )
    auditpol = meta.get("auditpol")
    if isinstance(auditpol, dict) and auditpol.get("checked"):
        disabled_count = int(auditpol.get("disabled_count", 0) or 0)
        tiles.append(
            _metric_tile(
                "AuditPol",
                "Complete" if disabled_count == 0 else f"{disabled_count} Gap(s)",
                "#15803D" if disabled_count == 0 else "#B45309",
            )
        )
    return f"<div class='m-grid'>{''.join(tiles)}</div>" if tiles else ""


def _render_runtime_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    tiles = []
    if "defender_realtime" in meta:
        rt = bool(meta["defender_realtime"])
        tiles.append(_metric_tile("Defender Real-Time", "ON" if rt else "OFF", "#15803D" if rt else "#C81E1E"))
    if "defender_sig_age_days" in meta and meta["defender_sig_age_days"] is not None:
        age = int(meta["defender_sig_age_days"])
        tiles.append(_metric_tile("Signature Age", f"{age}d", "#B45309" if age > 7 else "#15803D"))
    if "failed_logons_24h" in meta:
        fl = int(meta["failed_logons_24h"])
        tiles.append(_metric_tile("Failed Logons (24h)", str(fl), "#B45309" if fl >= 20 else "#15803D"))
    if "stopped_auto_services" in meta:
        st = len(meta["stopped_auto_services"])
        tiles.append(_metric_tile("Stopped Auto Services", str(st), "#B45309" if st else "#15803D"))
    if "failed_units" in meta:
        fu = len(meta["failed_units"])
        tiles.append(_metric_tile("Failed Systemd Units", str(fu), "#E03616" if fu else "#15803D"))
    if "crowdsec_decisions" in meta:
        tiles.append(_metric_tile("CrowdSec Decisions", str(meta["crowdsec_decisions"])))
    if "ssh_failures_recent" in meta:
        sf = int(meta["ssh_failures_recent"])
        tiles.append(_metric_tile("SSH Failures (24h)", str(sf), "#B45309" if sf >= 50 else "#15803D"))
    if "xprotect_version" in meta:
        tiles.append(_metric_tile("XProtect", str(meta["xprotect_version"]), "#15803D"))
    if "launchctl_count" in meta:
        tiles.append(_metric_tile("launchctl Services", str(meta["launchctl_count"])))
    if "auditd_active" in meta:
        ad = bool(meta["auditd_active"])
        tiles.append(_metric_tile("auditd", "Active" if ad else "Inactive", "#15803D" if ad else "#B45309"))
    if meta.get("clamav_installed"):
        tiles.append(_metric_tile("ClamAV", "Installed", "#15803D"))
    if "total_processes" in meta:
        tiles.append(_metric_tile("Running Processes", str(meta["total_processes"])))
    if "unsigned_procs_count" in meta:
        up = int(meta["unsigned_procs_count"])
        tiles.append(_metric_tile("Unsigned Non-OS Procs", str(up), "#B45309" if up else "#15803D"))
    sysmon = meta.get("sysmon")
    if isinstance(sysmon, dict) and sysmon:
        if not sysmon.get("installed"):
            tiles.append(_metric_tile("Sysmon", "Not installed", "#6D28D9"))
        elif not sysmon.get("running"):
            tiles.append(_metric_tile("Sysmon", "Stopped", "#C81E1E"))
        else:
            alerts = int(sysmon.get("alerts_24h", 0) or 0)
            tiles.append(_metric_tile("Sysmon", f"Active ({alerts} alerts)", "#15803D"))
    crit_ev = meta.get("critical_events_24h")
    if isinstance(crit_ev, dict) and crit_ev:
        if any(k in crit_ev for k in ("log_cleared", "crashes_24h", "defender_alerts_24h", "account_changes_24h")):
            crit_total = (
                int(crit_ev.get("log_cleared", 0) or 0)
                + int(crit_ev.get("crashes_24h", 0) or 0)
                + int(crit_ev.get("defender_alerts_24h", 0) or 0)
                + int(crit_ev.get("account_changes_24h", 0) or 0)
            )
        else:
            panic_val = crit_ev.get("kernel_panic_lines")
            panic_count = len(panic_val) if isinstance(panic_val, (list, tuple, set)) else int(crit_ev.get("kernel_panic_count", 0) or 0)
            crit_total = int(crit_ev.get("crit_count", 0) or 0) + panic_count
        tiles.append(_metric_tile("24h Critical Events", str(crit_total), "#E03616" if crit_total > 0 else "#15803D"))

    parts = [f"<div class='m-grid'>{''.join(tiles)}</div>"] if tiles else []
    procs = meta.get("running_third_party_procs", []) or []
    if procs:
        p_rows = []
        for pr in procs:
            p_rows.append(
                f"<tr>"
                f"<td><strong>{html.escape(str(pr.get('name', '')))}</strong></td>"
                f"<td><code>{html.escape(str(pr.get('pid', '')))}</code></td>"
                f"<td>{_sig_badge(str(pr.get('signature', 'Unchecked')))}</td>"
                f"<td class='muted' style='word-break:break-all;'>{html.escape(str(pr.get('path', '')))}</td>"
                f"</tr>"
            )
        parts.append(
            "<div class='svc-head'><strong>Active Non-OS Processes &amp; Signatures</strong></div>"
            "<div class='tbl-scroll'>"
            "<table><thead><tr><th>Process</th><th>PID</th><th>Signature</th><th>Executable Path</th></tr></thead>"
            f"<tbody>{''.join(p_rows)}</tbody></table></div>"
        )
    return "".join(parts)


def _render_databases_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    dbs = meta.get("detected_databases", []) or []
    exp_ports = meta.get("exposed_db_ports", []) or []
    eol_count = int(meta.get("eol_count", 0) or 0)
    tiles = [
        _metric_tile("Detected Engines", str(len(dbs))),
        _metric_tile("Exposed DB Ports", str(len(exp_ports)), "#C81E1E" if exp_ports else "#15803D"),
        _metric_tile("EOL Engines", str(eol_count), "#E03616" if eol_count else "#15803D"),
    ]
    tiles_html = f"<div class='m-grid'>{''.join(tiles)}</div>"
    if not dbs:
        return tiles_html + "<p class='muted'>No local or Docker database engines detected.</p>"

    rows = []
    for d in dbs:
        eol = bool(d.get("eol"))
        badge = (
            "<span class='badge' style='background:#E0361622;color:#E03616;border:1px solid #E0361655'>EOL</span>"
            if eol
            else "<span class='badge' style='background:#15803D22;color:#15803D;border:1px solid #15803D55'>Supported</span>"
        )
        rows.append(
            f"<tr><td><strong>{html.escape(str(d.get('engine', '')))}</strong></td>"
            f"<td><code>{html.escape(str(d.get('version', '')))}</code></td>"
            f"<td class='muted'>{html.escape(str(d.get('source', '')))}</td>"
            f"<td>{badge}</td></tr>"
        )
    return (
        tiles_html
        + "<table><thead><tr><th>Engine</th><th>Version</th><th>Source</th><th>Status</th></tr></thead>"
        + f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_appsec_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    ts = meta.get("tools_status", {}) or {}
    tiles = [
        _metric_tile("Configured Paths", str(meta.get("paths_count", 0))),
        _metric_tile("SCA", str(ts.get("sca", "n/a")), "#6D28D9" if ts.get("sca") == "not installed" else "#15803D"),
        _metric_tile("Secrets", str(ts.get("secrets", "n/a")), "#6D28D9" if ts.get("secrets") == "not installed" else "#15803D"),
        _metric_tile("IaC", str(ts.get("iac", "n/a")), "#6D28D9" if ts.get("iac") == "not installed" else "#15803D"),
        _metric_tile("SAST (--sast)", str(ts.get("sast", "on-demand (--sast)")), "#1D4ED8"),
    ]
    return f"<div class='m-grid'>{''.join(tiles)}</div>"


def _render_ai_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    runtimes = meta.get("runtimes", []) or []
    mcps = meta.get("mcp_servers", []) or []
    skills = meta.get("skills_scanned", []) or []
    exp_ports = meta.get("exposed_ai_ports", []) or []
    ext = meta.get("external_scanners", {}) or {}
    active_ext = [
        label
        for label, enabled in [
            ("skillspector", ext.get("skillspector")),
            ("snyk-agent-scan", ext.get("snyk_agent_scan")),
        ]
        if enabled
    ]

    tiles = [
        _metric_tile("AI Runtimes", str(len(runtimes))),
        _metric_tile("MCP Servers", str(len(mcps))),
        _metric_tile("Skills Scanned", str(len(skills))),
        _metric_tile("Exposed AI Ports", str(len(exp_ports)), "#C81E1E" if exp_ports else "#15803D"),
        _metric_tile("External Scanners", ", ".join(active_ext) if active_ext else "Built-in only", "#15803D" if active_ext else "#1D4ED8"),
    ]
    parts = [f"<div class='m-grid'>{''.join(tiles)}</div>"]

    if runtimes:
        rt_rows = "".join(
            f"<tr><td><strong>{html.escape(str(r.get('name', '')))}</strong></td>"
            f"<td><code>{html.escape(str(r.get('version', '')))}</code></td></tr>"
            for r in runtimes
        )
        parts.append(
            "<div class='svc-head'><strong>AI Runtimes &amp; CLIs</strong></div>"
            "<table><thead><tr><th>CLI</th><th>Version</th></tr></thead>"
            f"<tbody>{rt_rows}</tbody></table>"
        )

    if mcps:
        mcp_rows = "".join(
            f"<tr><td><strong>{html.escape(str(m.get('name', '')))}</strong></td>"
            f"<td><code>{html.escape(str(m.get('transport', '')))}</code></td>"
            f"<td class='muted' style='word-break:break-all;'><code>{html.escape(str(m.get('target', '')))}</code></td>"
            f"<td class='muted'>{html.escape(Path(str(m.get('source', ''))).name)}</td></tr>"
            for m in mcps
        )
        parts.append(
            "<div class='svc-head'><strong>MCP Servers</strong></div>"
            "<div class='tbl-scroll'>"
            "<table><thead><tr><th>Server</th><th>Transport</th><th>Command / URL</th><th>Config</th></tr></thead>"
            f"<tbody>{mcp_rows}</tbody></table></div>"
        )

    if skills:
        sk_rows = []
        for s in skills:
            st = str(s.get("status", Severity.OK))
            sc = _SEV_COLORS.get(st, "#15803D")
            sk_rows.append(
                f"<tr><td><strong>{html.escape(str(s.get('name', '')))}</strong></td>"
                f"<td><span class='badge' style='background:{sc}22;color:{sc};border:1px solid {sc}55'>{html.escape(st)}</span></td>"
                f"<td class='muted' style='word-break:break-all;'>{html.escape(str(s.get('path', '')))}</td></tr>"
            )
        parts.append(
            "<div class='svc-head'><strong>Scanned Agent Skills &amp; Rules</strong></div>"
            "<div class='tbl-scroll'>"
            "<table><thead><tr><th>Skill / Rule</th><th>Status</th><th>Path</th></tr></thead>"
            f"<tbody>{''.join(sk_rows)}</tbody></table></div>"
        )

    return "".join(parts)


def _render_browsers_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    browsers_found = meta.get("browsers_found", []) or []
    extensions = meta.get("extensions", []) or []
    ext_count = int(meta.get("extensions_count", len(extensions)) or 0)
    high_risk_count = int(meta.get("high_risk_count", 0) or 0)
    forced_count = int(meta.get("forced_policies_count", 0) or 0)
    active_proxy = bool(meta.get("active_proxy"))

    tiles = [
        _metric_tile("Browsers Found", ", ".join(browsers_found) if browsers_found else "None", "#1D4ED8" if browsers_found else "#55524B"),
        _metric_tile("Extensions", str(ext_count)),
        _metric_tile("High-Risk Perms", str(high_risk_count), "#B45309" if high_risk_count else "#15803D"),
        _metric_tile("Forced Policies", str(forced_count), "#E03616" if forced_count else "#15803D"),
        _metric_tile("System Proxy", "Active" if active_proxy else "None", "#B45309" if active_proxy else "#15803D"),
    ]
    parts = [f"<div class='m-grid'>{''.join(tiles)}</div>"]

    if extensions:
        max_rows = 100
        rows = []
        for ext in extensions[:max_rows]:
            is_risky = bool(ext.get("high_risk"))
            risky_perms = ext.get("risky_perms", []) or []
            if is_risky:
                perm_txt = ", ".join(str(p) for p in risky_perms)
                risk_cell = (
                    "<span class='badge' style='background:#B4530922;color:#B45309;border:1px solid #B4530955'>High-Risk</span>"
                    + (f" <code class='muted'>{html.escape(perm_txt)}</code>" if perm_txt else "")
                )
            else:
                risk_cell = "<span class='badge' style='background:#15803D22;color:#15803D;border:1px solid #15803D55'>Standard</span>"
            rows.append(
                f"<tr>"
                f"<td><strong>{html.escape(str(ext.get('browser', '')))}</strong></td>"
                f"<td><strong>{html.escape(str(ext.get('name', '')))}</strong> "
                f"<code class='muted'>{html.escape(str(ext.get('id', '')))}</code></td>"
                f"<td><code>{html.escape(str(ext.get('version', '')))}</code></td>"
                f"<td>{risk_cell}</td>"
                f"</tr>"
            )
        parts.append(
            "<div class='svc-head'><strong>Installed Browser Extensions</strong></div>"
            "<div class='tbl-scroll'>"
            "<table><thead><tr><th>Browser</th><th>Extension</th><th>Version</th><th>Risk</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table></div>"
        )
        if len(extensions) > max_rows:
            parts.append(f"<p class='muted'>Showing first {max_rows} of {len(extensions)} extensions.</p>")

    return "".join(parts)


def _render_simple_inventory(chk: CheckResult) -> str:
    meta = chk.metadata or {}
    tiles = []
    if chk.name == "cve":
        tiles.append(_metric_tile("Trivy Scanner", "Available" if chk.available else "Not installed", "#15803D" if chk.available else "#1D4ED8"))
        tiles.append(_metric_tile("Targets Scanned", str(len(meta.get("scanned_targets", [])))))
        if "kev_hits" in meta:
            kev_hits = meta["kev_hits"] or []
            tiles.append(_metric_tile("CISA KEV Hits", str(len(kev_hits)), "#C81E1E" if kev_hits else "#15803D"))
        if "certfr_hits" in meta:
            certfr_hits = meta["certfr_hits"] or []
            tiles.append(_metric_tile("CERT-FR Hits", str(len(certfr_hits)), "#C81E1E" if certfr_hits else "#15803D"))
    elif chk.name == "containers":
        tiles.append(_metric_tile("Docker Daemon", "Running" if chk.available else "Not available", "#15803D" if chk.available else "#1D4ED8"))
        if "running_count" in meta:
            tiles.append(_metric_tile("Running Containers", str(meta["running_count"])))
    elif chk.name == "backups":
        tiles.append(_metric_tile("Directory Targets", str(meta.get("targets_count", 0))))
        restic_cnt = int(meta.get("restic_count", 0) or 0)
        restic_repos = meta.get("restic_repos", []) or []
        tiles.append(_metric_tile("Restic Repos", str(restic_cnt)))
        borg_cnt = int(meta.get("borg_count", 0) or 0)
        borg_repos = meta.get("borg_repos", []) or []
        tiles.append(_metric_tile("Borg Repos", str(borg_cnt)))
        out = f"<div class='m-grid'>{''.join(tiles)}</div>"
        status_colors = {
            "fresh": "#15803D",
            "stale": "#E03616",
            "empty": "#E03616",
            "missing": "#E03616",
            "error": "#B45309",
            "skipped_remote": "#1D4ED8",
            "not_installed": "#6D28D9",
        }

        def _render_repo_table(title: str, snap_col: str, repos: list[dict[str, Any]]) -> str:
            rows = []
            for repo in repos:
                st = str(repo.get("status", "unknown"))
                sc = status_colors.get(st, "#55524B")
                age_val = repo.get("age_hours")
                age_txt = f"{age_val}h" if age_val is not None else "n/a"
                snap_txt = str(
                    repo.get("archive_name")
                    or repo.get("archive")
                    or repo.get("snapshot_id")
                    or repo.get("short_id")
                    or ""
                ) or "n/a"
                rows.append(
                    f"<tr>"
                    f"<td><strong>{html.escape(str(repo.get('name', '')))}</strong></td>"
                    f"<td><code>{html.escape(snap_txt)}</code></td>"
                    f"<td>{html.escape(age_txt)}</td>"
                    f"<td><span class='badge' style='background:{sc}22;color:{sc};border:1px solid {sc}55'>{html.escape(st)}</span></td>"
                    f"</tr>"
                )
            return (
                f"<div class='svc-head'><strong>{html.escape(title)}</strong></div>"
                "<div class='tbl-scroll'>"
                f"<table><thead><tr><th>Repo</th><th>{html.escape(snap_col)}</th><th>Age (h)</th><th>Status</th></tr></thead>"
                f"<tbody>{rows_html(rows)}</tbody></table></div>"
            )

        if restic_repos:
            out += _render_repo_table("Restic Repositories", "Snapshot", restic_repos)
        if borg_repos:
            out += _render_repo_table("Borg Repositories", "Snapshot / Archive", borg_repos)
        return out
    return f"<div class='m-grid'>{''.join(tiles)}</div>" if tiles else ""


def _render_tool_readiness_card(tools: list[dict[str, Any]]) -> str:
    installed_cnt = sum(1 for t in tools if t.get("status") == "installed")
    missing_cnt = sum(1 for t in tools if t.get("status") == "not_installed")
    na_cnt = sum(1 for t in tools if t.get("status") == "not_applicable")

    tiles = [
        _metric_tile("Installed", str(installed_cnt), "#15803D"),
        _metric_tile("Missing (Compatible)", str(missing_cnt), "#6D28D9" if missing_cnt else "#15803D"),
        _metric_tile("Other OS / N/A", str(na_cnt), "#55524B"),
    ]

    status_meta = {
        "installed": ("Installed", "#15803D"),
        "not_installed": ("Not Installed", "#6D28D9"),
        "not_applicable": ("Other OS / N/A", "#55524B"),
    }

    rows: list[str] = []
    for item in tools:
        status = str(item.get("status", "not_installed"))
        status_lbl, sc = status_meta.get(status, ("Other OS / N/A", "#55524B"))
        display_name = str(item.get("display_name") or item.get("tool") or "")
        tool_id = str(item.get("tool") or "")
        module = str(item.get("module") or "")
        install_cmd = str(item.get("install_cmd_str") or "")
        official_url = str(item.get("official_url") or "")
        note = str(item.get("note") or "")
        supported_os = [str(s) for s in (item.get("supported_os") or ())]

        tool_cell = f"<strong>{html.escape(display_name)}</strong>"
        if tool_id and tool_id.lower() != display_name.lower():
            tool_cell += f"<div class='muted' style='font-size:0.76rem;'><code>{html.escape(tool_id)}</code></div>"

        guide_parts: list[str] = []
        if install_cmd:
            guide_parts.append(f"<div><code>{html.escape(install_cmd)}</code></div>")
        if official_url:
            esc_url = html.escape(official_url)
            guide_parts.append(
                f"<div><a href='{esc_url}' target='_blank' rel='noopener noreferrer' style='color:#1D4ED8;'>{esc_url}</a></div>"
            )
        if note:
            guide_parts.append(f"<div class='muted' style='font-size:0.78rem;'>{html.escape(note)}</div>")
        if status == "not_applicable" and supported_os:
            guide_parts.append(
                f"<div class='muted' style='font-size:0.78rem;'>Supports: {html.escape(', '.join(supported_os))}</div>"
            )
        guide_cell = "".join(guide_parts) if guide_parts else "<span class='muted'>&mdash;</span>"

        rows.append(
            "<tr>"
            f"<td>{tool_cell}</td>"
            f"<td><span class='cat-tag'>{html.escape(module)}</span></td>"
            f"<td><span class='badge' style='background:{sc}22;color:{sc};border:1px solid {sc}55'>{html.escape(status_lbl)}</span></td>"
            f"<td>{guide_cell}</td>"
            "</tr>"
        )

    quick_note = ""
    if missing_cnt > 0:
        quick_note = (
            "<div class='install-box'>"
            "<div><strong>Quick install:</strong> Run <code>python vision.py --install-missing</code> "
            "(or <code>python3 vision.py --install-missing</code> on Linux/macOS) to install compatible missing tools interactively.</div>"
            "</div>"
        )

    return (
        "<div class='card vis-card' data-vis-cat='ALL' style='border-top:3px solid #E03616;'>"
        "<div class='vis-head'>"
        "<div class='vis-title'>"
        "<strong>TOOL COVERAGE &amp; READINESS</strong>"
        "<span class='badge' style='background:#E0361622;color:#1D4ED8;border:1px solid #E0361655'>HOST TOOLS</span>"
        "</div>"
        f"<span class='tool-pill'>{len(tools)} tracked</span>"
        "</div>"
        "<div class='vis-desc'>OS-aware coverage and readiness of optional third-party security scanners and audit CLIs across Vision modules.</div>"
        f"<div class='m-grid'>{''.join(tiles)}</div>"
        "<div class='tbl-scroll'>"
        "<table><thead><tr><th>Tool</th><th>Module</th><th>Status</th><th>Install Command / Official Guide</th></tr></thead>"
        f"<tbody>{rows_html(rows)}</tbody></table></div>"
        f"{quick_note}"
        "</div>"
    )


def _render_category_visibility_card(chk: CheckResult) -> str:
    sc = _SEV_COLORS.get(chk.status, "#55524B")
    info_findings = [f for f in chk.findings if f.severity not in _ACTION_SEVS]

    extra_html = ""
    if chk.name == "system":
        extra_html = _render_system_inventory(chk)
    elif chk.name == "storage":
        extra_html = _render_storage_inventory(chk)
    elif chk.name == "updates":
        extra_html = _render_updates_inventory(chk)
    elif chk.name == "network":
        extra_html = _render_network_inventory(chk)
    elif chk.name == "crypto":
        extra_html = _render_crypto_inventory(chk)
    elif chk.name == "databases":
        extra_html = _render_databases_inventory(chk)
    elif chk.name == "appsec":
        extra_html = _render_appsec_inventory(chk)
    elif chk.name == "ai":
        extra_html = _render_ai_inventory(chk)
    elif chk.name == "browsers":
        extra_html = _render_browsers_inventory(chk)
    elif chk.name == "hardening":
        extra_html = _render_hardening_inventory(chk)
    elif chk.name == "persistence":
        extra_html = _render_persistence_inventory(chk)
    elif chk.name == "runtime":
        extra_html = _render_runtime_inventory(chk)
    else:
        extra_html = _render_simple_inventory(chk)

    info_cards = "".join(_render_finding_card(f, extra_class="info-card") for f in info_findings)
    if not extra_html and not info_cards:
        extra_html = "<p class='muted'>Status nominal. No extra inventory or notes for this category.</p>"

    mod_desc = MODULE_DESCRIPTIONS.get(chk.category, "")
    desc_html = f"<div class='vis-desc'>{html.escape(mod_desc)}</div>" if mod_desc else ""

    return (
        f"<div class='card vis-card' data-vis-cat='{html.escape(chk.category)}' style='border-top:3px solid {sc};'>"
        f"<div class='vis-head'>"
        f"<div class='vis-title'>"
        f"<strong>{html.escape(chk.category.upper())}</strong>"
        f"<span class='badge' style='background:{sc}22;color:{sc};border:1px solid {sc}55'>{html.escape(chk.status)}</span>"
        f"</div>"
        f"<span class='tool-pill'>{html.escape(chk.tool_used)}</span>"
        f"</div>"
        f"{desc_html}"
        f"<div class='vis-summary'>{html.escape(chk.summary)}</div>"
        f"{extra_html}"
        f"{info_cards}"
        f"</div>"
    )


def render_html(
    report: Report,
    diff: dict[str, Any] | None = None,
    history: list[dict[str, Any]] | None = None,
) -> str:
    """Build a standalone static HTML dashboard using a zero-scroll Master-Detail App Shell."""
    counts = report.summary.get("counts", {})
    overall = report.summary.get("overall_status", Severity.OK)
    overall_color = _SEV_COLORS.get(overall, "#55524B")
    elevated = bool(report.summary.get("elevated", True))
    elev_hint = str(report.summary.get("elevation_hint", ""))
    priv_badge = (
        "<span class='badge' style='background:#15803D22;color:#15803D;border:1px solid #15803D55;'>ADMIN / ROOT</span>"
        if elevated
        else "<span class='badge' style='background:#B4530922;color:#B45309;border:1px solid #B4530955;'>NON-ADMIN (PARTIAL)</span>"
    )
    priv_banner = (
        ""
        if elevated or not elev_hint
        else (
            "<div class='priv-banner'>"
            "<strong style='color:#B45309;'>Partial Visibility (Not Running as Admin / root):</strong> "
            f"{html.escape(elev_hint)}"
            "</div>"
        )
    )

    all_findings = [f for chk in report.checks for f in chk.findings]
    all_findings.sort(key=lambda f: -Severity.rank(f.severity))
    action_findings = [f for f in all_findings if f.severity in _ACTION_SEVS]

    # Left Sidebar items
    sidebar_items = [
        f"<button type='button' class='nav-item active' data-nav-cat='ALL' onclick=\"selectCategory('ALL', this)\">"
        f"<span class='nav-left'><span class='dot' style='background:{overall_color};'></span><span>All Categories</span></span>"
        f"<span class='nav-count'>{len(action_findings)} fix</span>"
        f"</button>"
    ]
    for chk in report.checks:
        sc = _SEV_COLORS.get(chk.status, "#55524B")
        n_act = sum(1 for f in chk.findings if f.severity in _ACTION_SEVS)
        is_warn = chk.status in {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW}
        dot_style = f"background:{sc};box-shadow:0 0 8px {sc};" if is_warn else f"background:{sc};"
        row_bg = f"background:{sc}0f;" if is_warn else ""
        if n_act > 0:
            right_badge = (
                f"<span class='nav-count' style='color:{sc};border-color:{sc}66;background:{sc}22;font-weight:700;'>"
                f"{n_act} fix</span>"
            )
        else:
            right_badge = (
                f"<span class='nav-count' style='color:{sc};border-color:{sc}55;background:{sc}18;font-weight:600;'>"
                f"{html.escape(chk.status)}</span>"
            )
        sidebar_items.append(
            f"<button type='button' class='nav-item' style='{row_bg}' data-nav-cat='{html.escape(chk.category)}' "
            f"onclick=\"selectCategory('{html.escape(chk.category)}', this)\">"
            f"<span class='nav-left'><span class='dot' style='{dot_style}'></span><span>{html.escape(chk.category.capitalize())}</span></span>"
            f"{right_badge}"
            f"</button>"
        )

    action_cards_html = "\n".join(_render_finding_card(f, extra_class="action-card") for f in action_findings)
    action_findings_json = json.dumps(
        [f.to_dict() for f in action_findings],
        ensure_ascii=False,
        indent=2,
    ).replace("</", "<\\/")
    tool_readiness = report.summary.get("tool_readiness") or []
    vis_cards_list = [_render_category_visibility_card(chk) for chk in report.checks]
    if tool_readiness:
        vis_cards_list.insert(0, _render_tool_readiness_card(tool_readiness))
    vis_cards_html = "\n".join(vis_cards_list)

    # History & Diff view
    diff_summary_txt = "First scan"
    diff_detail_html = "<p class='muted'>First scan (no previous baseline).</p>"
    if diff and diff.get("has_previous"):
        added = diff.get("added", [])
        resolved = diff.get("resolved", [])
        diff_summary_txt = f"+{len(added)} / -{len(resolved)}"
        diff_detail_html = (
            f"<div class='meta-row'>"
            f"<span><strong>Previous baseline:</strong> <code>{html.escape(str(diff.get('previous_timestamp', '')))}</code></span>"
            f"<span style='color:#E03616;'><strong>+{len(added)} new</strong></span>"
            f"<span style='color:#15803D;'><strong>-{len(resolved)} resolved</strong></span>"
            f"</div>"
        )

    hist_count = len(history) if history else 0
    cat_descriptions = {
        "ALL": f"Aggregated local security posture, network exposure, cryptographic readiness, and configuration drift across all {len(MODULE_DESCRIPTIONS)} supervision modules.",
        **MODULE_DESCRIPTIONS,
    }
    cat_desc_json = json.dumps(cat_descriptions).replace("</", "<\\/")
    history_table = "<p class='muted'>No scan history recorded yet.</p>"
    if history:
        hist_rows = []
        for h in reversed(history[-15:]):
            hst = h.get("overall_status", Severity.OK)
            hc = _SEV_COLORS.get(hst, "#55524B")
            hcounts = h.get("counts", {})
            hist_rows.append(
                f"<tr>"
                f"<td><code>{html.escape(str(h.get('timestamp', '')))}</code></td>"
                f"<td><span class='badge' style='background:{hc}22;color:{hc};border:1px solid {hc}55'>{html.escape(hst)}</span></td>"
                f"<td>{hcounts.get(Severity.CRITICAL, 0)}</td>"
                f"<td>{hcounts.get(Severity.HIGH, 0)}</td>"
                f"<td>{hcounts.get(Severity.MEDIUM, 0)}</td>"
                f"<td>{hcounts.get(Severity.INFO, 0)}</td>"
                f"</tr>"
            )
        history_table = (
            "<table><thead><tr><th>Date UTC</th><th>Status</th><th>CRIT</th><th>HIGH</th><th>MED</th><th>INFO</th></tr></thead>"
            f"<tbody>{''.join(hist_rows)}</tbody></table>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vision | {html.escape(report.hostname)}</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='5' fill='%23111111'/%3E%3Cpath d='M3 16 Q16 6 29 16 Q16 26 3 16 Z' fill='none' stroke='%23F4F1EA' stroke-width='2' stroke-linejoin='round'/%3E%3Ccircle cx='16' cy='16' r='5' fill='%23E03616'/%3E%3Cpath d='M16 11.5 L17.3 16 L16 20.5 L14.7 16 Z' fill='%23111111'/%3E%3C/svg%3E">
<style>
  :root {{ --bg:#F4F1EA; --panel:#FFFFFF; --panel2:#EAE5DA; --border:#D5CFC2; --border-strong:#111111; --text:#111111; --muted:#55524B; --accent:#E03616; }}
  * {{ box-sizing:border-box; }}
  html, body {{ height:100%; margin:0; padding:0; font-family:"Space Grotesk",-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); -webkit-font-smoothing:antialiased; }}
  code, pre, .mitre-tag, .kpi-pill, .nav-count {{ font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }}
  .app-shell {{ display:flex; flex-direction:column; height:100vh; overflow:hidden; }}
  .topbar {{ min-height:60px; padding:8px 18px; background:var(--bg); border-bottom:1.5px solid var(--border-strong); display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; flex-shrink:0; }}
  .brand {{ display:flex; align-items:center; gap:10px; }}
  .brand-eye {{ display:block; color:var(--text); flex-shrink:0; }}
  .brand-title {{ font-weight:800; font-size:1rem; letter-spacing:0.04em; color:var(--text); }}
  .host-meta {{ color:var(--muted); font-size:0.8rem; }}
  .mode-switch {{ display:inline-flex; background:var(--panel2); border:1px solid var(--border); border-radius:7px; padding:3px; gap:4px; }}
  .mode-btn {{ background:transparent; color:var(--muted); border:none; border-radius:5px; padding:6px 14px; font-size:0.84rem; font-weight:600; cursor:pointer; }}
  .mode-btn.active {{ background:var(--border-strong); color:var(--bg); }}
  .top-right {{ display:flex; align-items:center; gap:6px; flex-wrap:wrap; }}
  .kpi-pill {{ background:var(--panel); border:1px solid var(--border); border-radius:5px; padding:4px 9px; font-size:0.75rem; font-weight:700; cursor:pointer; color:var(--text); }}
  .kpi-pill:hover {{ border-color:var(--border-strong); }}
  .hist-btn {{ background:var(--panel); border:1px solid var(--border); border-radius:5px; padding:5px 10px; font-size:0.78rem; font-weight:600; color:var(--text); cursor:pointer; }}
  .hist-btn.active {{ border-color:var(--accent); background:#FEF2EE; color:var(--accent); }}

  .workspace {{ display:flex; flex:1; min-height:0; }}
  .sidebar {{ width:248px; background:var(--bg); border-right:1px solid var(--border); padding:12px 10px; overflow-y:auto; flex-shrink:0; display:flex; flex-direction:column; gap:3px; }}
  .nav-item {{ width:100%; display:flex; align-items:center; justify-content:space-between; gap:8px; padding:8px 10px; border:1px solid transparent; border-left:3px solid transparent; border-radius:6px; background:transparent; color:var(--text); cursor:pointer; font-size:0.86rem; text-align:left; }}
  .nav-item:hover {{ background:var(--panel2); }}
  .nav-item.active {{ background:var(--panel); border-color:var(--border); border-left-color:var(--accent); font-weight:700; }}
  .nav-left {{ display:flex; align-items:center; gap:9px; min-width:0; }}
  .dot {{ width:9px; height:9px; border-radius:50%; flex-shrink:0; }}
  .nav-count {{ font-size:0.7rem; color:var(--muted); padding:1px 6px; border-radius:999px; border:1px solid var(--border); background:var(--panel); white-space:nowrap; }}

  .main-panel {{ flex:1; overflow-y:auto; padding:22px 26px; min-width:0; }}
  .panel-head {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:flex-start; gap:12px; margin-bottom:16px; padding-bottom:12px; border-bottom:1.5px solid var(--border-strong); }}
  .panel-title-wrap {{ flex:1; min-width:240px; }}
  .panel-title {{ font-size:1.22rem; font-weight:800; margin:0; letter-spacing:-0.02em; }}
  .panel-desc {{ margin:5px 0 0 0; color:var(--muted); font-size:0.86rem; line-height:1.45; max-width:900px; }}
  .quick-toggle {{ background:var(--panel); color:var(--text); border:1px solid var(--border-strong); border-radius:6px; padding:6px 12px; font-size:0.82rem; font-weight:600; cursor:pointer; }}
  .quick-toggle:hover {{ background:var(--border-strong); color:var(--bg); }}

  .filters {{ display:flex; flex-wrap:wrap; align-items:center; gap:6px; margin-bottom:14px; }}
  .filters button {{ background:var(--panel); color:var(--muted); border:1px solid var(--border); border-radius:5px; padding:5px 12px; cursor:pointer; font-size:0.81rem; font-weight:600; }}
  .filters button.active {{ border-color:var(--border-strong); background:var(--border-strong); color:var(--bg); }}
  .filters button.copy-json-btn {{ margin-left:auto; color:var(--text); border-color:var(--border-strong); background:var(--panel); font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }}
  .filters button.copy-json-btn:hover {{ background:var(--border-strong); color:var(--bg); }}
  .filters button.copy-json-btn.copied {{ background:#15803D; border-color:#15803D; color:#FFFFFF; }}

  .card {{ background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:15px 16px; margin-bottom:12px; }}
  .f-head {{ display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-bottom:8px; }}
  .f-title {{ font-size:0.97rem; font-weight:700; color:var(--text); }}
  .cat-tag {{ font-size:0.71rem; color:var(--muted); background:var(--panel2); padding:2px 7px; border-radius:4px; text-transform:uppercase; font-weight:700; border:1px solid var(--border); }}
  .mitre-tag {{ font-size:11px; padding:2px 6px; border-radius:4px; background:var(--panel2); color:var(--text); border:1px solid var(--border); }}
  pre.detail {{ margin:8px 0; padding:10px 12px; background:var(--bg); border:1px solid var(--border); border-radius:6px; overflow-x:auto; font-size:0.82rem; color:var(--text); white-space:pre-wrap; }}
  .fix-box {{ margin-top:8px; padding:9px 12px; background:#FEF2EE; border:1px solid #E0361644; border-left:3px solid var(--accent); border-radius:6px; font-size:0.86rem; color:#7F1D1D; }}
  .install-box {{ margin-top:8px; padding:9px 12px; background:#F5F3FF; border:1px solid #6D28D944; border-radius:6px; font-size:0.85rem; color:#4C1D95; display:flex; flex-direction:column; gap:4px; }}
  .install-box a {{ color:#1D4ED8; text-decoration:underline; }}
  .install-box code {{ background:var(--panel); padding:2px 6px; border-radius:4px; border:1px solid var(--border); color:var(--text); }}

  .vis-head {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:8px; margin-bottom:6px; }}
  .vis-title {{ display:flex; align-items:center; gap:8px; font-size:1rem; }}
  .vis-desc {{ color:var(--muted); font-size:0.83rem; line-height:1.4; margin-bottom:6px; padding:6px 10px; background:var(--bg); border-left:2px solid var(--border-strong); border-radius:4px; }}
  .vis-summary {{ color:var(--muted); font-size:0.87rem; margin-bottom:12px; }}
  .tool-pill {{ font-size:0.74rem; color:var(--muted); background:var(--bg); border:1px solid var(--border); padding:2px 8px; border-radius:999px; }}

  .m-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:10px; margin-bottom:12px; }}
  .m-tile {{ background:var(--bg); border:1px solid var(--border); border-radius:6px; padding:9px 11px; }}
  .m-lbl {{ font-size:0.74rem; color:var(--muted); margin-bottom:3px; }}
  .m-val {{ font-size:0.96rem; font-weight:700; }}
  .sub-block {{ background:var(--bg); border:1px solid var(--border); border-radius:6px; padding:10px 12px; margin-bottom:12px; }}
  .sub-lbl {{ font-size:0.8rem; color:var(--muted); margin-bottom:6px; }}
  .meta-row {{ display:flex; flex-wrap:wrap; gap:14px; font-size:0.85rem; padding:9px 12px; background:var(--bg); border:1px solid var(--border); border-radius:6px; margin-bottom:12px; }}

  .prog-wrap {{ display:flex; align-items:center; gap:10px; }}
  .progress-bar {{ flex:1; height:8px; background:#E5E0D5; border-radius:999px; overflow:hidden; min-width:80px; }}
  .progress-fill {{ height:100%; border-radius:999px; }}
  .prog-lbl {{ font-size:0.82rem; font-weight:700; white-space:nowrap; }}

  table {{ width:100%; border-collapse:collapse; margin-top:4px; }}
  th, td {{ text-align:left; padding:9px 12px; border-bottom:1px solid var(--border); font-size:0.84rem; vertical-align:middle; }}
  th {{ color:var(--muted); font-weight:700; font-size:0.74rem; text-transform:uppercase; position:sticky; top:0; background:var(--panel2); z-index:2; }}
  .tbl-scroll {{ max-height:420px; overflow-y:auto; border:1px solid var(--border); border-radius:6px; margin-bottom:14px; }}
  .tbl-scroll table {{ margin-top:0; }}
  .svc-head {{ margin:16px 0 8px 0; font-size:0.9rem; color:var(--text); display:flex; align-items:center; justify-content:space-between; }}
  .info-card {{ margin-top:10px; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.72rem; font-weight:700; white-space:nowrap; }}
  .muted {{ color:var(--muted); font-size:0.85rem; }}

  .svc-toolbar {{ display:flex; flex-wrap:wrap; align-items:center; gap:12px; margin-bottom:8px; }}
  .svc-toolbar input[type=text] {{ flex:1; min-width:220px; padding:8px 10px; border-radius:6px; border:1px solid var(--border); background:var(--panel); color:var(--text); }}
  .chk-lbl {{ font-size:0.85rem; color:var(--muted); display:flex; align-items:center; gap:6px; cursor:pointer; }}
  .priv-banner {{ background:#FFFBEB; border:1px solid #B4530944; border-left:4px solid #B45309; border-radius:8px; padding:10px 14px; margin-bottom:14px; font-size:0.86rem; line-height:1.4; color:var(--text); }}

  @media (max-width: 820px) {{
    .app-shell {{ height:auto; overflow:visible; }}
    .workspace {{ flex-direction:column; }}
    .sidebar {{ width:100%; flex-direction:row; overflow-x:auto; border-right:none; border-bottom:1px solid var(--border); }}
    .nav-item {{ width:auto; flex-shrink:0; }}
    .main-panel {{ overflow-y:visible; padding:14px; }}
  }}
</style>
</head>
<body>
<div class="app-shell">
  <header class="topbar">
    <div class="brand">
      <svg class="brand-eye" viewBox="0 0 36 22" width="34" height="21" aria-hidden="true">
        <path d="M3 9 C10 2.5, 26 2.5, 33 9" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>
        <path d="M2 12 Q18 1.5 34 12 Q18 22.5 2 12 Z" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linejoin="round"/>
        <circle cx="18" cy="12" r="5.6" fill="#E03616"/>
        <path d="M18 7.2 L19.45 12 L18 16.8 L16.55 12 Z" fill="#111111"/>
      </svg>
      <div>
        <div class="brand-title">VISION v{html.escape(report.version)} | {html.escape(report.hostname)}</div>
        <div class="host-meta">{html.escape(report.os_name)} {html.escape(report.os_version)} &bull; {html.escape(report.timestamp)}</div>
      </div>
      <span class="badge" style="background:{overall_color}18;color:{overall_color};border:1px solid {overall_color}55;">{html.escape(overall)}</span>
      {priv_badge}
    </div>

    <div class="mode-switch">
      <button type="button" class="mode-btn active" id="mode-btn-actions" onclick="switchMode('actions')">Action Required ({len(action_findings)})</button>
      <button type="button" class="mode-btn" id="mode-btn-visibility" onclick="switchMode('visibility')">Visibility ({len(report.checks)})</button>
    </div>

    <div class="top-right">
      <button type="button" class="kpi-pill" style="color:#C81E1E;" onclick="jumpActionSev('CRITICAL')">CRIT {counts.get(Severity.CRITICAL, 0)}</button>
      <button type="button" class="kpi-pill" style="color:#E03616;" onclick="jumpActionSev('HIGH')">HIGH {counts.get(Severity.HIGH, 0)}</button>
      <button type="button" class="kpi-pill" style="color:#B45309;" onclick="jumpActionSev('MEDIUM')">MED {counts.get(Severity.MEDIUM, 0)}</button>
      <button type="button" class="kpi-pill" style="color:#0F766E;" onclick="jumpActionSev('LOW')">LOW {counts.get(Severity.LOW, 0)}</button>
      <button type="button" class="kpi-pill" style="color:#1D4ED8;" onclick="switchMode('visibility')">INFO {counts.get(Severity.INFO, 0)}</button>
      <button type="button" class="hist-btn" id="btn-history" onclick="openHistory()">Diff</button>
    </div>
  </header>

  <div class="workspace">
    <aside class="sidebar">
      {''.join(sidebar_items)}
    </aside>

    <main class="main-panel">
      {priv_banner}
      <div class="panel-head">
        <div class="panel-title-wrap">
          <h1 class="panel-title" id="panel-title">All Categories | Action Required</h1>
          <p class="panel-desc" id="panel-desc">{html.escape(cat_descriptions["ALL"])}</p>
        </div>
        <button type="button" class="quick-toggle" id="quick-toggle-btn" onclick="toggleOppositeMode()">Switch to Visibility &rarr;</button>
      </div>

      <section id="view-actions">
        <div class="filters">
          <button class="active" data-sev-btn="ALL" onclick="filterActionSev('ALL', this)">All</button>
          <button data-sev-btn="CRITICAL" onclick="filterActionSev('CRITICAL', this)">CRITICAL</button>
          <button data-sev-btn="HIGH" onclick="filterActionSev('HIGH', this)">HIGH</button>
          <button data-sev-btn="MEDIUM" onclick="filterActionSev('MEDIUM', this)">MEDIUM</button>
          <button data-sev-btn="LOW" onclick="filterActionSev('LOW', this)">LOW</button>
          <button type="button" class="copy-json-btn" id="btn-copy-actions-json" onclick="copyActionRequiredJson()">Copy JSON ({len(action_findings)})</button>
        </div>
        <div id="action-list">{action_cards_html}</div>
        <div id="action-empty" class="card" style="display:none;border-left:4px solid #15803D;">
          <strong style="color:#15803D;">No actions required</strong>
          <span class="muted" id="action-empty-label"> for this category.</span>
          <button type="button" class="quick-toggle" style="margin-left:10px;" onclick="switchMode('visibility')">Open Visibility &rarr;</button>
        </div>
      </section>

      <section id="view-visibility" style="display:none;">
        {vis_cards_html}
      </section>

      <section id="view-history" style="display:none;">
        <div class="card">
          <h2 style="margin-top:0;font-size:1rem;">Baseline Diff &amp; Scan History</h2>
          {diff_detail_html}
          {history_table}
        </div>
      </section>
    </main>
  </div>
</div>

<script>
const CAT_DESCRIPTIONS = {cat_desc_json};
const ACTION_REQUIRED_JSON = {action_findings_json};
let currentMode = 'actions';
let currentSev = 'ALL';
let currentCat = 'ALL';

function applyState() {{
  document.getElementById('view-actions').style.display = (currentMode === 'actions') ? 'block' : 'none';
  document.getElementById('view-visibility').style.display = (currentMode === 'visibility') ? 'block' : 'none';
  document.getElementById('view-history').style.display = (currentMode === 'history') ? 'block' : 'none';

  document.getElementById('mode-btn-actions').classList.toggle('active', currentMode === 'actions');
  document.getElementById('mode-btn-visibility').classList.toggle('active', currentMode === 'visibility');
  document.getElementById('btn-history').classList.toggle('active', currentMode === 'history');

  const catLabel = (currentCat === 'ALL') ? 'All Categories' : currentCat.toUpperCase();
  const modeLabel = (currentMode === 'actions') ? 'Action Required' : (currentMode === 'visibility') ? 'Visibility' : 'History & Diff';
  document.getElementById('panel-title').textContent = `${{catLabel}} | ${{modeLabel}}`;
  const descEl = document.getElementById('panel-desc');
  if (descEl) {{
    descEl.textContent = (currentMode === 'history')
      ? 'Compares current findings against the previous baseline and tracks local posture trends over time.'
      : (CAT_DESCRIPTIONS[currentCat] || '');
  }}

  const qt = document.getElementById('quick-toggle-btn');
  if (currentMode === 'history') {{
    qt.textContent = 'Back to Action Required';
  }} else if (currentMode === 'actions') {{
    qt.textContent = `View ${{catLabel}} Visibility →`;
  }} else {{
    qt.textContent = `View ${{catLabel}} Actions →`;
  }}

  let visibleActions = 0;
  document.querySelectorAll('.action-card').forEach(el => {{
    const okSev = (currentSev === 'ALL' || el.dataset.sev === currentSev);
    const okCat = (currentCat === 'ALL' || el.dataset.cat === currentCat);
    const show = okSev && okCat;
    el.style.display = show ? 'block' : 'none';
    if (show) visibleActions++;
  }});

  const emptyBox = document.getElementById('action-empty');
  emptyBox.style.display = (visibleActions === 0) ? 'block' : 'none';
  document.getElementById('action-empty-label').textContent =
    (currentCat === 'ALL') ? ' across all categories.' : ` for ${{currentCat.toUpperCase()}}.`;

  document.querySelectorAll('.vis-card').forEach(el => {{
    el.style.display = (currentCat === 'ALL' || el.dataset.visCat === currentCat) ? 'block' : 'none';
  }});

  document.querySelector('.main-panel').scrollTop = 0;
}}

function selectCategory(cat, btn) {{
  currentCat = cat;
  if (currentMode === 'history') currentMode = 'actions';
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  if (btn) btn.classList.add('active');
  applyState();
}}

function switchMode(mode) {{
  currentMode = mode;
  applyState();
}}

function toggleOppositeMode() {{
  currentMode = (currentMode === 'actions') ? 'visibility' : 'actions';
  applyState();
}}

function openHistory() {{
  currentMode = (currentMode === 'history') ? 'actions' : 'history';
  applyState();
}}

function filterActionSev(sev, btn) {{
  currentSev = sev;
  document.querySelectorAll('[data-sev-btn]').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  applyState();
}}

function jumpActionSev(sev) {{
  currentMode = 'actions';
  const btn = document.querySelector(`[data-sev-btn="${{sev}}"]`);
  filterActionSev(sev, btn);
}}

function filterServices() {{
  const q = (document.getElementById('svc-search')?.value || '').trim().toLowerCase();
  const tpOnly = document.getElementById('svc-tp-only')?.checked || false;
  document.querySelectorAll('.svc-row').forEach(row => {{
    const okText = !q || row.dataset.search.includes(q);
    const okTp = !tpOnly || row.dataset.tp === '1';
    row.style.display = (okText && okTp) ? '' : 'none';
  }});
}}

function copyActionRequiredJson() {{
  const payload = JSON.stringify(ACTION_REQUIRED_JSON, null, 2);
  const btn = document.getElementById('btn-copy-actions-json');
  const markCopied = () => {{
    if (!btn) return;
    const orig = btn.dataset.origLabel || btn.textContent;
    btn.dataset.origLabel = orig;
    btn.textContent = 'Copied!';
    btn.classList.add('copied');
    clearTimeout(btn._copyTimer);
    btn._copyTimer = setTimeout(() => {{
      btn.textContent = orig;
      btn.classList.remove('copied');
    }}, 2000);
  }};
  const fallbackCopy = () => {{
    const ta = document.createElement('textarea');
    ta.value = payload;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {{ document.execCommand('copy'); markCopied(); }} catch (_) {{}}
    document.body.removeChild(ta);
  }};
  if (navigator.clipboard && window.isSecureContext) {{
    navigator.clipboard.writeText(payload).then(markCopied).catch(fallbackCopy);
  }} else {{
    fallbackCopy();
  }}
}}

applyState();
</script>
</body>
</html>
"""


def write_html(
    report: Report,
    output_path: Path,
    diff: dict[str, Any] | None = None,
    history: list[dict[str, Any]] | None = None,
) -> None:
    """Write static HTML report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html(report, diff, history=history), encoding="utf-8")
