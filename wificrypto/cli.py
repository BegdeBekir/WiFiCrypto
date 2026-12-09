"""WiFiCrypto — how well each wireless network is protected, read from what its access points announce.

Every beacon and probe response carries the network's security policy: the RSN element (WPA2 / WPA3: ciphers, key
management, management-frame protection), the WPA1 vendor element, the RSN extension (SAE hash-to-element, SAE-PK), the
privacy bit (WEP) and the OWE transition element. WiFiCrypto decodes them for every access point and reports the
weaknesses: no encryption, WEP, WPA1 and TKIP, pre-shared keys open to offline guessing, missing or optional PMF
(spoofed deauthentication), WPA3 transition mode (downgrade), SAE without hash-to-element (Dragonblood side channels),
WPA3 with PMF not required, and inconsistent settings across the access points of one network. Listening only."""
from __future__ import annotations

import asyncio

from . import __version__
from . import _core as core
from . import _wifi as wifi
from . import _wificap as cap

COLUMNS = [("ssid", "SSID"), ("bssid", "BSSID"), ("band", "BAND"), ("security", "SECURITY"), ("akm", "KEY MGMT"),
           ("pairwise", "CIPHER"), ("group", "GROUP"), ("pmf", "PMF"), ("extras", "NOTES")]

GRADE = {"critical": "F", "high": "D", "medium": "C", "low": "B", "info": "A"}


def row(b: dict) -> dict:
    s = b["security"]
    notes = []
    if s["h2e"]:
        notes.append("SAE-H2E")
    if s["sae_pk"]:
        notes.append("SAE-PK")
    if b["ie"].get("ft"):
        notes.append("802.11r")
    if b["ie"].get("owe_transition"):
        notes.append("OWE-transition->%s" % (b["ie"]["owe_transition"].get("ssid") or b["ie"]["owe_transition"].get("bssid")))
    if s["wpa1"]:
        notes.append("WPA1-element")
    if b["ie"].get("passpoint"):
        notes.append("Passpoint-R%d" % b["ie"]["passpoint"]["release"])
    return {"ssid": b["ssid"] or "<hidden>", "bssid": b["bssid"], "band": b["band"], "channel": b["channel"], "security": s["label"],
            "akm": ",".join(s["akm"]), "pairwise": ",".join(s["pairwise"]), "group": s["group"],
            "group_mgmt": (b["ie"].get("rsn") or {}).get("group_mgmt", ""),
            "pmf": "" if s["open"] or s["wep"] else s["pmf"], "extras": " ".join(notes), "grade": "A"}


def network_findings(b: dict) -> list:
    """-> [(check, title, severity, detail, evidence, fix)] for one access point."""
    s, name = b["security"], b["ssid"] or b["bssid"]
    ev = {"bssid": b["bssid"], "ssid": b["ssid"], "security": s["label"], "akm": s["akm"], "pairwise": s["pairwise"],
          "group": s["group"], "pmf": s["pmf"]}
    out = []
    if s["wep"]:
        out.append(("wifi-wep", "'%s' uses WEP" % name, "critical",
                    "WEP is broken since 2001: its key is recovered from captured traffic in minutes, whatever its length, and "
                    "anyone holding it reads and injects every frame.", ev,
                    "Replace WEP with WPA3-SAE or WPA2/WPA3-Enterprise; retire devices that support nothing better."))
        return out
    if s["open"]:
        owe = b["ie"].get("owe_transition")
        if owe:
            out.append(("wifi-owe-transition", "Open network '%s' is the transition side of an OWE network" % name, "low",
                        "Legacy clients join the open BSS without any encryption; OWE-capable clients move to '%s' (%s). The "
                        "open side remains readable and spoofable." % (owe.get("ssid", ""), owe.get("bssid", "")), dict(ev, owe=owe),
                        "Drop the open side once clients support OWE (Wi-Fi Enhanced Open)."))
        else:
            out.append(("wifi-open", "'%s' has no encryption" % name, "high",
                        "Every frame on an open network is readable by anyone nearby, and anyone can set up an access point "
                        "with the same name that clients join without warning. A captive portal does not encrypt the air.", ev,
                        "Use WPA3-SAE / WPA2-PSK, or OWE (Enhanced Open) for guest networks; keep the guest network isolated."))
        return out
    if s["wpa1"]:
        out.append(("wifi-wpa1", "'%s' still offers WPA (version 1)" % name, "high",
                    "The WPA1 element is announced%s. WPA1 is deprecated, implies TKIP for at least some clients and "
                    "keeps the network open to TKIP attacks (Beck-Tews / Ohigashi-Morii keystream recovery and injection)." % (
                        " next to WPA2 (mixed mode)" if s["wpa2"] else ""), ev, "Disable WPA1 / mixed mode: RSN (WPA2/WPA3) with CCMP only."))
    if "TKIP" in s["pairwise"]:
        out.append(("wifi-tkip", "'%s' allows the TKIP cipher" % name, "high",
                    "TKIP is deprecated (802.11-2012) and Wi-Fi Alliance no longer certifies it: its MIC is weak and allows "
                    "keystream recovery and packet injection; it also caps clients at 54 Mbit/s.", ev,
                    "Allow CCMP (AES) only; replace clients that need TKIP."))
    elif s["group"] == "TKIP":
        out.append(("wifi-tkip-group", "'%s' uses TKIP for broadcast traffic" % name, "medium",
                    "Unicast traffic uses CCMP but the group (broadcast / multicast) cipher is TKIP, usually because a legacy "
                    "client is still supported: broadcast traffic gets TKIP's weaknesses.", ev, "Set the group cipher to CCMP."))
    if s["sae"] and s["pmf"] != "required" and not s["transition"]:
        out.append(("wifi-sae-pmf-not-required", "WPA3 network '%s' does not require PMF" % name, "high",
                    "WPA3-SAE mandates management-frame protection; with PMF %s the network is not WPA3-compliant and clients "
                    "can be disconnected with spoofed frames." % s["pmf"], ev, "Set PMF to required (ieee80211w=2)."))
    if s["transition"]:
        out.append(("wifi-wpa3-transition", "'%s' runs WPA2/WPA3 transition mode" % name, "medium",
                    "The same passphrase is offered over SAE and over WPA2-PSK. An attacker with a fake WPA2-only access point "
                    "of the same name gets clients to use WPA2 and captures a handshake that is guessable offline "
                    "(Dragonblood downgrade) — the passphrase keeps WPA2's weakness.", ev,
                    "Move to WPA3-only (SAE) once clients allow, or run a separate WPA3-only SSID; enable SAE transition "
                    "disable on clients that support it."))
    if s["psk"] and not s["enterprise"]:
        out.append(("wifi-psk", "'%s' uses a pre-shared key (%s)" % (name, ",".join(a for a in s["akm"] if "PSK" in a)), "medium",
                    "Everyone shares one passphrase: it cannot be revoked per user, it leaks with every ex-employee and "
                    "device, and any captured handshake or PMKID lets an attacker guess it offline at GPU speed; a weak "
                    "passphrase falls quickly. Anyone who knows it can also decrypt other clients' traffic.", ev,
                    "Use WPA2/WPA3-Enterprise (802.1X) for staff; WPA3-SAE otherwise, with a long random passphrase rotated regularly."))
    if s["sae"] and not s["h2e"]:
        out.append(("wifi-sae-no-h2e", "SAE on '%s' without hash-to-element" % name, "low",
                    "The access point does not announce SAE-H2E, so the password element is derived with the original "
                    "hunting-and-pecking loop, which has leaked timing and cache side channels (Dragonblood, CVE-2019-9494). "
                    "WPA3 on 6 GHz requires H2E.", ev, "Enable H2E (sae_pwe=1 or 2 on hostapd; 'SAE H2E' on controllers)."))
    if (s["psk"] or s["enterprise"]) and not s["sae"] and s["pmf"] == "off":
        out.append(("wifi-pmf-off", "'%s' does not protect management frames" % name, "medium",
                    "Without 802.11w (PMF) anyone in range can disconnect clients with spoofed deauthentication / "
                    "disassociation frames: a denial of service at will, and the usual first step to capture a handshake "
                    "or push clients onto a fake access point.", ev, "Enable PMF (optional for mixed clients, required where possible)."))
    elif (s["psk"] or s["enterprise"]) and s["pmf"] == "optional" and not s["transition"]:
        out.append(("wifi-pmf-optional", "PMF only optional on '%s'" % name, "low",
                    "Clients that do not negotiate PMF can still be disconnected with spoofed management frames.", ev,
                    "Require PMF once every client supports it (Wi-Fi 6 and WPA3 clients must)."))
    pp = b["ie"].get("passpoint")
    if pp:
        an = b["ie"].get("access_network") or {}
        ois = b["ie"].get("roaming_oi") or []
        pev = dict(ev, passpoint_release=pp["release"], dgaf_disabled=pp["dgaf_disabled"], access_network=an.get("type", ""),
                   roaming_consortium=ois)
        out.append(("wifi-passpoint", "'%s' is a Passpoint (Hotspot 2.0) network, release %d" % (name, pp["release"]), "info",
                    "The access point advertises Hotspot 2.0%s%s: clients with a matching provider profile join it "
                    "automatically, without the user choosing it. Passpoint client profiles must validate the server "
                    "certificate (check them with WLANProfileAudit)." % (
                        " on a %s network" % an["type"] if an.get("type") else "",
                        ", roaming consortium %s" % ", ".join(ois) if ois else ""), pev,
                    "Keep Passpoint on an isolated network segment; rely on EAP-TLS / SIM-based credentials."))
        if not pp["dgaf_disabled"]:
            out.append(("wifi-passpoint-dgaf", "Passpoint on '%s' forwards group-addressed frames (DGAF not disabled)" % name, "low",
                        "Downstream group-addressed forwarding is enabled: every client of the public hotspot shares the group key, "
                        "so one authenticated client can forge broadcast / multicast frames to the others (Hole196-type "
                        "injection, rogue ARP / DHCP). Hotspot 2.0 expects DGAF to be disabled.", pev,
                        "Disable DGAF (hostapd disable_dgaf=1) and enable proxy ARP."))
    if b["ie"].get("ft") and s["psk"]:
        out.append(("wifi-ft-psk", "'%s' uses fast roaming (802.11r) with a pre-shared key" % name, "low",
                    "FT-PSK exposes key names in authentication frames that an attacker can solicit without a client, which "
                    "makes offline passphrase guessing possible with no handshake capture at all.", ev,
                    "Use 802.11r with 802.1X or SAE; with PSK, keep the passphrase long and random."))
    return out


def consistency(bss: dict) -> list:
    """SSIDs whose access points disagree on security: a weaker sibling weakens the whole network."""
    by = {}
    for b in bss.values():
        if b["ssid"]:
            by.setdefault(b["ssid"], []).append(b)
    out = []
    for ssid, aps in by.items():
        labels = {(b["security"]["label"], b["security"]["pmf"]) for b in aps}
        if len(labels) > 1:
            out.append(core.Finding(ssid, None, "wifi-inconsistent-security", "Access points of '%s' announce different security" % ssid,
                                    "medium", "Clients roam between these access points and can be steered to the weakest one: %s." % (
                                        "; ".join("%s = %s (PMF %s)" % (b["bssid"], b["security"]["label"], b["security"]["pmf"]) for b in aps)),
                                    {"ssid": ssid, "aps": {b["bssid"]: b["security"]["label"] for b in aps}},
                                    "Apply one security profile to every access point of the SSID — or, if one is not yours, "
                                    "check it with RogueAPDetect."))
    return out


async def run(args) -> int:
    report = core.Report("wificrypto", __version__, targets=1)
    try:
        frames, where = await asyncio.to_thread(cap.gather, args, "wificrypto", core)
    except cap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    bss = {k: b for k, b in wifi.bss_table(frames).items() if wifi.selected(b, args.ssid)}
    rows = []
    for b in sorted(bss.values(), key=lambda b: ((b["ssid"] or "~").lower(), b["bssid"])):
        r = row(b)
        worst = "info"
        for check, title, sev, detail, ev, fix in network_findings(b):
            report.findings.append(core.Finding(wifi.label(b), None, check, title, sev, detail, ev, fix))
            if core.sev_at_least(sev, worst):
                worst = sev
        r["grade"] = GRADE[worst]
        rows.append(r)
    report.findings += consistency(bss)
    report.results = rows
    if not rows:
        core.info("wificrypto: no access point seen in %s" % where, args.quiet)
    core.write_report(report, args, COLUMNS + [("grade", "GRADE")])
    return 0


def parser():
    p = core.base_parser("wificrypto", "Judge the security of every wireless network in range — WEP, open, WPA / TKIP, WPA2-PSK, "
                         "PMF, WPA3 transition mode, SAE hash-to-element, OWE — from the beacons and probe responses alone. "
                         "Sends nothing.", __version__,
                         epilog="examples:\n  sudo wificrypto --monitor wlan0 --duration 120\n"
                                "  wificrypto --pcap survey.pcap --ssid CORP-WIFI -o crypto.md")
    cap.add_capture_args(p, duration=60)
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
