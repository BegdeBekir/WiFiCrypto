import json
import os

import pytest

from wificrypto import _wifi as wifi
from wificrypto import _wificap as cap
from wificrypto import cli

DATA = os.path.join(os.path.dirname(__file__), "data")
LAB = os.path.join(DATA, "wifi_lab.pcap")


def frames(name="wifi_lab.pcap"):
    return [f for f in (cap.decode(*p) for p in cap.read_file(os.path.join(DATA, name))) if f]


def run(tmp_path, *argv):
    out = tmp_path / "r.json"
    assert cli.main(["--pcap", LAB, "-q", "-o", str(out), "--format", "json"] + list(argv)) == 0
    return json.loads(out.read_text(encoding="utf-8"))


def checks(report):
    return sorted({f["check"] for f in report["findings"]})


def test_grades_and_findings(tmp_path):
    r = run(tmp_path)
    assert checks(r) == ["wifi-ft-psk", "wifi-inconsistent-security", "wifi-open", "wifi-owe-transition", "wifi-pmf-off",
                         "wifi-pmf-optional", "wifi-psk", "wifi-sae-no-h2e", "wifi-tkip", "wifi-wep", "wifi-wpa1",
                         "wifi-wpa3-transition"]
    grade = {(x["ssid"], x["security"]): x["grade"] for x in r["results"]}
    assert grade[("OLD-WEP", "WEP")] == "F" and grade[("GUEST", "Open")] == "D" and grade[("CORP-5G", "WPA3-SAE")] == "A"
    assert grade[("GUEST-OWE-HIDDEN", "OWE")] == "A" and grade[("GUEST-OWE", "Open")] == "B"
    assert grade[("CORP-TRANS", "WPA2/WPA3-transition")] == "C"


def test_severities(tmp_path):
    r = run(tmp_path)
    sev = {}
    for f in r["findings"]:
        sev.setdefault(f["check"], f["severity"])
    assert sev["wifi-wep"] == "critical" and sev["wifi-open"] == "high" and sev["wifi-tkip"] == "high"
    assert sev["wifi-wpa3-transition"] == "medium" and sev["wifi-sae-no-h2e"] == "low"


def test_sae_without_pmf_required():
    b = {"ssid": "X", "bssid": "00:11:22:33:44:55", "ie": {}, "security": {
        "label": "WPA3-SAE", "akm": ["SAE"], "pairwise": ["CCMP-128"], "group": "CCMP-128", "pmf": "optional", "wpa1": False,
        "wpa2": True, "wep": False, "open": False, "h2e": True, "sae_pk": False, "transition": False, "owe": False,
        "enterprise": False, "psk": False, "sae": True}}
    assert [c for c, *_ in cli.network_findings(b)] == ["wifi-sae-pmf-not-required"]


def test_ssid_filter(tmp_path):
    r = run(tmp_path, "--ssid", "OLD-WEP")
    assert checks(r) == ["wifi-wep"]


def test_passpoint_elements():
    rsn = bytes([48, 20, 1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 4, 1, 0, 0, 0x0F, 0xAC, 1, 0x80, 0])
    inter = bytes([107, 1, 0x13])                                   # free public, internet
    roam = bytes([111, 5, 0, 0x03, 0x00, 0x1B, 0xC5])
    for conf, dgaf in ((0x10, False), (0x21, True)):
        hs20 = bytes([221, 5, 0x50, 0x6F, 0x9A, 16, conf])
        ie = wifi.d11.parse_ies(bytes([0, 4]) + b"Pass" + rsn + inter + roam + hs20)
        assert ie["passpoint"] == {"release": (conf >> 4) + 1, "dgaf_disabled": dgaf}
        assert ie["access_network"] == {"type": "free public", "internet": True} and ie["roaming_oi"] == ["001bc5"]
        sec = wifi.d11.security(ie, True)
        b = {"ssid": "Pass", "bssid": "00:11:22:33:44:55", "ie": ie, "security": sec}
        found = {c: sev for c, _, sev, *_ in cli.network_findings(b)}
        assert found["wifi-passpoint"] == "info"
        assert ("wifi-passpoint-dgaf" in found) is (not dgaf)
        assert "Passpoint-R%d" % ((conf >> 4) + 1) in cli.row(dict(b, band="5", channel=36))["extras"]
