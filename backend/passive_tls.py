"""Opt-in, metadata-only TLS observation on a selected local network interface."""
import os


_CIPHERS = {
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}
_GROUPS = {23: "secp256r1", 24: "secp384r1", 25: "secp521r1", 29: "x25519",
           30: "x448", 0x11EC: "X25519MLKEM768"}
_VERSIONS = {0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}
_MAX_FLOWS = 500


def available_interfaces():
    if os.environ.get("CRYPTOBOM_ENABLE_PASSIVE_CAPTURE") != "1":
        raise RuntimeError("passive capture is disabled; set CRYPTOBOM_ENABLE_PASSIVE_CAPTURE=1 to enable it")
    try:
        from scapy.all import get_if_list
    except ImportError as e:
        raise RuntimeError("Scapy is required for passive capture; install backend requirements") from e
    return get_if_list()


def _interface_options(interface_names, adapters, active_interface):
    adapters_by_name = {getattr(adapter, "network_name", ""): adapter for adapter in adapters}
    options = []
    for name in interface_names:
        adapter = adapters_by_name.get(name)
        parts = []
        adapter_name = getattr(adapter, "name", "") if adapter else ""
        description = getattr(adapter, "description", "") if adapter else ""
        address = getattr(adapter, "ip", "") if adapter else ""
        if adapter_name:
            parts.append(adapter_name)
        if description and description != adapter_name:
            parts.append(description)
        if address:
            parts.append(address)
        is_default = name == active_interface
        if is_default:
            parts.append("active route")
        options.append({
            "name": name,
            "label": " | ".join(parts) or name,
            "is_default": is_default,
        })
    return sorted(options, key=lambda option: not option["is_default"])


def available_interface_options():
    interface_names = available_interfaces()
    from scapy.all import conf

    active_interface = conf.route.route("1.1.1.1")[0]
    return _interface_options(interface_names, conf.ifaces.values(), active_interface)


def _extension(msg, type_id):
    for ext in getattr(msg, "ext", None) or []:
        if getattr(ext, "type", None) == type_id:
            return ext
    return None


def _server_name(hello):
    ext = _extension(hello, 0)
    if ext:
        for item in getattr(ext, "servernames", []) or []:
            name = getattr(item, "servername", b"")
            if name:
                if isinstance(name, bytes):
                    try:
                        return name.decode("idna")
                    except UnicodeError:
                        return name.decode("ascii", "replace")
                return str(name)
    return None


def _hello_version(hello, server=False):
    if server:
        selected = _extension(hello, 43)
        if selected and getattr(selected, "version", None) is not None:
            value = selected.version
        else:
            value = getattr(hello, "version", None)
    else:
        value = getattr(hello, "version", None)
    return _VERSIONS.get(int(value), f"0x{int(value):04x}" if value is not None else "unknown")


def _selected_group(hello):
    ext = _extension(hello, 51)
    share = getattr(ext, "server_share", None) if ext else None
    group = getattr(share, "group", None) if share else None
    return _GROUPS.get(int(group), f"group-{int(group)}") if group is not None else None


def _certificates(message, location):
    from cryptography import x509
    from scanner_engine import cert_info

    found = []
    for item in getattr(message, "certs", []) or []:
        raw = item if isinstance(item, bytes) else (
            getattr(item, "cert", None) or getattr(item, "data", None))
        if not raw:
            continue
        try:
            certificate = x509.load_der_x509_certificate(bytes(raw))
            found.append(cert_info(certificate, "tls", location))
        except (TypeError, ValueError):
            continue
    return found


def _flow_key(src, sport, dst, dport):
    return tuple(sorted(((src, int(sport)), (dst, int(dport)))))


def capture_tls_metadata(interface, duration_seconds):
    """Capture only TLS ClientHello/ServerHello metadata; packet payloads are never stored."""
    if os.environ.get("CRYPTOBOM_ENABLE_PASSIVE_CAPTURE") != "1":
        raise RuntimeError("passive capture is disabled; set CRYPTOBOM_ENABLE_PASSIVE_CAPTURE=1 to enable it")
    if not isinstance(duration_seconds, int) or not 1 <= duration_seconds <= 60:
        raise ValueError("capture duration must be between 1 and 60 seconds")
    interfaces = available_interfaces()
    if interface not in interfaces:
        raise ValueError("interface is not available on this machine")

    try:
        from scapy.all import IP, IPv6, TCP, sniff
        from scapy.layers.tls.all import TLS, TLSCertificate, TLSClientHello, TLSServerHello
        from scapy.layers.tls.session import TLSSession
    except ImportError as e:
        raise RuntimeError("Scapy TLS support is unavailable; reinstall backend requirements") from e

    flows = {}

    def observe(packet):
        if not packet.haslayer(TCP) or not packet.haslayer(TLS):
            return
        ip = packet.getlayer(IP) or packet.getlayer(IPv6)
        if ip is None:
            return
        tcp = packet[TCP]
        flow_id = _flow_key(ip.src, tcp.sport, ip.dst, tcp.dport)
        if flow_id not in flows and len(flows) >= _MAX_FLOWS:
            return
        state = flows.setdefault(flow_id, {
            "client": None, "server": None, "server_name": None, "client_hello": None,
            "server_hello": None, "client_ciphers": [], "version": None, "cipher": None, "group": None,
            "certificates": [],
        })
        client_hello_type = TLSClientHello
        server_hello_type = TLSServerHello
        for message in getattr(packet[TLS], "msg", []) or []:
            if isinstance(message, client_hello_type):
                state["client"] = (ip.src, int(tcp.sport))
                state["server"] = (ip.dst, int(tcp.dport))
                state["server_name"] = _server_name(message)
                state["client_hello"] = True
                state["client_ciphers"] = [
                    _CIPHERS.get(int(cipher), f"0x{int(cipher):04x}")
                    for cipher in getattr(message, "ciphers", []) or []
                ][:100]
            elif isinstance(message, server_hello_type):
                state["server"] = (ip.src, int(tcp.sport))
                state["client"] = (ip.dst, int(tcp.dport))
                state["server_hello"] = True
                state["version"] = _hello_version(message, server=True)
                cipher = getattr(message, "cipher", None)
                state["cipher"] = _CIPHERS.get(int(cipher), f"0x{int(cipher):04x}") if cipher is not None else None
                state["group"] = _selected_group(message)
            elif isinstance(message, TLSCertificate):
                location = f"{state['server_name'] or ip.src}:{tcp.sport}"
                state["certificates"].extend(_certificates(message, location))

    try:
        sniff(iface=interface, filter="tcp and (port 443 or port 8443)", timeout=duration_seconds,
              store=False, session=TLSSession, prn=observe)
    except Exception as e:
        raise RuntimeError(f"packet capture failed: {e}") from e

    results = []
    for state in flows.values():
        if not state["client_hello"]:
            continue
        server = state["server"]
        if not server:
            continue
        server_ip = server[0]
        location = f"{state['server_name'] or server_ip}:{server[1]}"
        version = state["version"] or "unknown"
        negotiated = {"version": version, "cipher": state["cipher"] or "unknown"}
        certs = state["certificates"]
        results.append({
            "host": state["server_name"] or server_ip,
            "port": server[1],
            "location": location,
            "reachable": bool(state["server_hello"]),
            "passive": True,
            "error": None if state["server_hello"] else "Only ClientHello observed; no ServerHello was captured",
            "negotiated": negotiated if state["server_hello"] else None,
            "versions": {version: True} if version != "unknown" else {},
            "weak_ciphers": {},
            "group": state["group"],
            "pq_hybrid": ("mlkem" in (state["group"] or "").lower()) if state["group"] else None,
            "trusted": None,
            "trust_error": "Passive capture cannot validate certificate trust",
            "certificates": certs,
            "client_cipher_suites": state["client_ciphers"],
            "certificate_visibility": ("TLS 1.3 encrypts certificate messages; unavailable to passive capture"
                                       if version == "TLSv1.3" or version == "unknown"
                                       else "visible only if the certificate handshake message was captured"),
        })
    return results
