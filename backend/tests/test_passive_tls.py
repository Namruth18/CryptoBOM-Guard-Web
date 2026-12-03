import scapy.all as scapy
from scapy.layers.tls.all import TLS, TLSClientHello, TLSServerHello
from scapy.layers.inet import IP, TCP

import passive_tls


def test_passive_capture_records_handshake_metadata(monkeypatch):
    monkeypatch.setattr(passive_tls, "available_interfaces", lambda: ["test0"])
    monkeypatch.setenv("CRYPTOBOM_ENABLE_PASSIVE_CAPTURE", "1")

    client_hello = IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=54000, dport=443) / TLS(
        msg=[TLSClientHello(ciphers=[0xC02F, 0x1301])]
    )
    server_hello = IP(src="198.51.100.20", dst="192.0.2.10") / TCP(sport=443, dport=54000) / TLS(
        msg=[TLSServerHello(version=0x0303, cipher=0xC02F)]
    )

    def fake_sniff(**kwargs):
        assert kwargs["store"] is False
        assert kwargs["timeout"] == 10
        kwargs["prn"](client_hello)
        kwargs["prn"](server_hello)

    monkeypatch.setattr(scapy, "sniff", fake_sniff)
    monkeypatch.setenv("CRYPTOBOM_ENABLE_PASSIVE_CAPTURE", "1")

    results = passive_tls.capture_tls_metadata("test0", 10)

    assert len(results) == 1
    result = results[0]
    assert result["passive"] is True
    assert result["reachable"] is True
    assert result["negotiated"] == {
        "version": "TLSv1.2",
        "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    }
    assert result["client_cipher_suites"] == [
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_AES_128_GCM_SHA256",
    ]
    assert result["certificates"] == []


def test_passive_capture_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("CRYPTOBOM_ENABLE_PASSIVE_CAPTURE", raising=False)

    try:
        passive_tls.available_interfaces()
    except RuntimeError as exc:
        assert "disabled" in str(exc)
    else:
        raise AssertionError("passive capture should be disabled unless explicitly enabled")


def test_passive_scan_turns_observed_algorithms_into_findings(monkeypatch):
    from scanner_engine import perform_passive_scan

    monkeypatch.setattr(passive_tls, "capture_tls_metadata", lambda interface, duration: [{
        "location": "service.example:443",
        "reachable": True,
        "negotiated": {"version": "TLSv1.2", "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
        "group": "x25519",
        "certificates": [],
    }])

    result = perform_passive_scan("test0", 5)

    algorithms = {finding["algorithm"] for finding in result["findings"]}
    assert {"ECDH", "AES-128", "X25519"} <= algorithms
    assert result["tls"][0]["location"] == "service.example:443"
