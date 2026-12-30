"""Huella acotada de servicios: banner, HTTP, TLS y SMB.

Sólo lectura, una petición acotada por prueba: sin autenticación, sin payloads
y sin modificar el objetivo. Todo CPE derivado es un candidato; no confirma que
la versión sea vulnerable ni que exista un exploit utilizable.
"""
import hashlib
import re
import socket
import ssl
import struct
import time
from datetime import datetime, timezone

TIMEOUT = 1.0
MAX_BANNER = 4096
MAX_HTTP = 65536
MAX_TITLE = 200

SERVICES = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 80: 'HTTP', 110: 'POP3',
    139: 'NetBIOS', 143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 587: 'SMTP',
    993: 'IMAPS', 995: 'POP3S', 3306: 'MySQL', 3389: 'RDP', 5900: 'VNC',
    8080: 'HTTP alternativo', 8443: 'HTTPS alternativo',
}
GREETING_PORTS = (21, 22, 23, 25, 110, 143, 587, 5900)
HTTP_PORTS = (80, 8080)
TLS_PORTS = (443, 8443)

# vendor:product tal como lo publica NVD para los productos que sabemos reconocer.
PRODUCTS = {
    'openssh': ('openbsd', 'openssh'),
    'dropbear': ('mkj', 'dropbear_ssh'),
    'apache': ('apache', 'http_server'),
    'httpd': ('apache', 'http_server'),
    'nginx': ('f5', 'nginx'),
    'openresty': ('openresty', 'openresty'),
    'microsoft-iis': ('microsoft', 'internet_information_services'),
    'lighttpd': ('lighttpd', 'lighttpd'),
    'vsftpd': ('vsftpd', 'vsftpd'),
    'proftpd': ('proftpd', 'proftpd'),
    'filezilla': ('filezilla-project', 'filezilla_server'),
    'php': ('php', 'php'),
    'tomcat': ('apache', 'tomcat'),
    'jetty': ('eclipse', 'jetty'),
    'samba': ('samba', 'samba'),
}
CPE_PRIORITY = {445: 0, 139: 0, 443: 1, 8443: 1, 80: 1, 8080: 1, 22: 2}

OID_NAMES = {
    b'\x55\x04\x03': 'CN',
    b'\x55\x04\x06': 'C',
    b'\x55\x04\x07': 'L',
    b'\x55\x04\x08': 'ST',
    b'\x55\x04\x0a': 'O',
    b'\x55\x04\x0b': 'OU',
}
OID_SAN = b'\x55\x1d\x11'

SMB2_DIALECTS = {
    0x0202: 'SMB 2.0.2',
    0x0210: 'SMB 2.1',
    0x0300: 'SMB 3.0',
    0x0302: 'SMB 3.0.2',
    0x0311: 'SMB 3.1.1',
}
PROBE_ERRORS = (OSError, ValueError, ssl.SSLError, NotImplementedError, TypeError)


def service_name(port):
    return SERVICES.get(port, 'Desconocido')


def identify_text(text):
    """Producto/versión a partir de un banner o cabecera. Sin coincidencia inventada."""
    low = (text or '').lower()
    for key, (vendor, product) in PRODUCTS.items():
        match = re.search(rf'(?<![a-z]){re.escape(key)}[/_\s-]*v?(\d+(?:\.\d+){{0,3}})', low)
        if match:
            return dict(Vendor=vendor, Producto=product, Version=match.group(1))
        if key in low:
            return dict(Vendor=vendor, Producto=product, Version='')
    return dict(Vendor='', Producto='', Version='')


def _clean_component(value):
    return re.sub(r'[^a-z0-9._-]+', '_', (value or '').strip().lower()).strip('_') or '*'


def build_cpe(vendor, product, version):
    return (f'cpe:2.3:a:{_clean_component(vendor)}:{_clean_component(product)}:'
            f'{_clean_component(version)}:*:*:*:*:*:*:*')


def _read_until(stream, terminators=(b'\n',), limit=MAX_BANNER):
    data = b''
    while len(data) < limit:
        try:
            chunk = stream.recv(min(1024, limit - len(data)))
        except PROBE_ERRORS:
            break
        if not chunk:
            break
        data += chunk
        if any(token in data for token in terminators):
            break
    return data


def grab_banner(ip, port, timeout=TIMEOUT):
    """Los protocolos de saludo se anuncian solos; se leen como máximo 4 KiB."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as stream:
            stream.settimeout(timeout)
            return _read_until(stream)
    except PROBE_ERRORS:
        return b''


def _banner_entry(port, raw):
    text = (raw or b'').decode('iso-8859-1', 'replace').replace('\x00', '').strip()
    entry = dict(Puerto=port, Servicio=service_name(port), Vendor='',
                 Producto='', Version='', Detalle=text[:300])
    if port == 22:
        match = re.match(r'SSH-(\d+\.\d+)-(\S+)', text)
        if match:
            entry['Detalle'] = f"SSH {match.group(1)} · {match.group(2)}"[:300]
            entry.update(identify_text(match.group(2)))
    elif port == 5900:
        match = re.match(r'RFB (\d{3}\.\d{3})', text)
        if match:
            entry['Detalle'] = f"VNC RFB {match.group(1)}; producto no identificado"
    elif port == 21 and 'pure-ftpd' in text.lower():
        entry['Detalle'] = text[:300]
    else:
        entry.update(identify_text(text))
    return entry


def _read_http(stream, timeout):
    data = b''
    deadline = time.monotonic() + timeout
    while len(data) < MAX_HTTP:
        if b'</title>' in data.lower():
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        stream.settimeout(remaining)
        try:
            chunk = stream.recv(min(8192, MAX_HTTP - len(data)))
        except TimeoutError:
            break
        if not chunk:
            break
        data += chunk
    return data


def http_metadata(ip, port, secure=False, hostname='', timeout=TIMEOUT):
    """GET acotado: sólo cabeceras y <title>. No guarda cuerpo, cookies ni credenciales."""
    host = hostname or ip
    raw = socket.create_connection((ip, port), timeout=timeout)
    stream = raw
    try:
        if secure:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            stream = context.wrap_socket(raw, server_hostname=host)
        stream.settimeout(timeout)
        stream.sendall(
            f'GET / HTTP/1.1\r\nHost: {host}:{port}\r\n'
            'Accept: text/html\r\nAccept-Encoding: identity\r\n'
            'Connection: close\r\nUser-Agent: NetworkSentinel-Audit/1\r\n\r\n'.encode('ascii', 'replace'))
        data = _read_http(stream, timeout)
    finally:
        stream.close()
        if stream is not raw:
            raw.close()
    head, _, body = data.partition(b'\r\n\r\n')
    lines = head.decode('iso-8859-1', 'replace').split('\r\n')
    match = re.match(r'HTTP/1\.[01] (\d{3})', lines[0]) if lines else None
    headers = {}
    for line in lines[1:]:
        if ':' not in line:
            continue
        name, value = line.split(':', 1)
        name = name.strip().lower()
        if name in ('server', 'x-powered-by'):
            headers[name] = value.strip()[:200]
    title = ''
    match_title = re.search(rb'<title[^>]*>(.*?)</title>', body[:MAX_HTTP], re.I | re.S)
    if match_title:
        text = re.sub(rb'<[^>]+>', b' ', match_title.group(1)).decode('utf-8', 'replace')
        title = re.sub(r'\s+', ' ', text).strip()[:MAX_TITLE]
    return dict(status=int(match.group(1)) if match else 0, title=title,
                server=headers.get('server', ''), powered_by=headers.get('x-powered-by', ''))


def _der_tlv(data, offset):
    if offset + 2 > len(data):
        raise ValueError('DER truncado')
    tag, length = data[offset], data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError('Longitud DER no válida')
        length = int.from_bytes(data[offset:offset + count], 'big')
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError('DER truncado')
    return tag, data[offset:end], end


def _decode_string(tag, value):
    if tag == 0x1E:
        return value.decode('utf-16-be', 'replace')
    if tag == 0x0C:
        return value.decode('utf-8', 'replace')
    if tag in (0x13, 0x16):
        return value.decode('ascii', 'replace')
    return value.decode('latin-1', 'replace')


def _parse_name(sequence):
    result, offset = {}, 0
    while offset < len(sequence):
        tag, rdn, offset = _der_tlv(sequence, offset)
        if tag != 0x31:
            continue
        position = 0
        while position < len(rdn):
            tag, attribute, position = _der_tlv(rdn, position)
            if tag != 0x30:
                continue
            position_atv = 0
            tag_oid, oid, position_atv = _der_tlv(attribute, position_atv)
            tag_value, value, position_atv = _der_tlv(attribute, position_atv)
            name = OID_NAMES.get(oid) if tag_oid == 0x06 else None
            if name and name not in result:
                result[name] = _decode_string(tag_value, value)[:200]
    return result


def _parse_validity(value):
    dates, offset = [], 0
    while offset < len(value):
        tag, raw, offset = _der_tlv(value, offset)
        text = raw.decode('ascii', 'replace')
        if tag == 0x17 and len(text) >= 12:
            year = int(text[:2])
            text = f'{year + 1900 if year >= 50 else year + 2000:04d}' + text[2:]
        dates.append(text)
    return dates


def _parse_sans(value):
    tag, sequence, _ = _der_tlv(value, 0)
    if tag != 0x30:
        return []
    names, offset = [], 0
    while offset < len(sequence):
        tag, raw, offset = _der_tlv(sequence, offset)
        if tag == 0x82:
            names.append(raw.decode('ascii', 'replace')[:200])
        elif tag == 0x87 and len(raw) == 4:
            names.append(socket.inet_ntoa(raw))
    return names[:20]


def _certificate_time(text):
    if not text:
        return 0.0
    try:
        if text.endswith('Z'):
            return datetime.strptime(text[:-1], '%Y%m%d%H%M%S').replace(tzinfo=timezone.utc).timestamp()
        return ssl.cert_time_to_seconds(text)
    except (ValueError, OverflowError):
        return 0.0


def parse_certificate(der):
    """Campos mínimos de un X.509 DER sin dependencias externas."""
    tag, certificate, _ = _der_tlv(der, 0)
    if tag != 0x30:
        raise ValueError('Certificado no es una secuencia DER')
    tag, tbs, _ = _der_tlv(certificate, 0)
    if tag != 0x30:
        raise ValueError('TBSCertificate no válido')
    offset = 0
    tag, _, offset = _der_tlv(tbs, offset)
    if tag == 0xA0:
        tag, _, offset = _der_tlv(tbs, offset)
    if tag != 0x02:
        raise ValueError('Número de serie no válido')
    tag, _, offset = _der_tlv(tbs, offset)
    tag, issuer, offset = _der_tlv(tbs, offset)
    tag, validity, offset = _der_tlv(tbs, offset)
    tag, subject, offset = _der_tlv(tbs, offset)
    tag, _, offset = _der_tlv(tbs, offset)
    dates = _parse_validity(validity)
    sans = []
    while offset < len(tbs):
        tag, value, offset = _der_tlv(tbs, offset)
        if tag != 0xA3:
            continue
        tag, extensions, _ = _der_tlv(value, 0)
        if tag != 0x30:
            continue
        position = 0
        while position < len(extensions):
            tag, extension, position = _der_tlv(extensions, position)
            if tag != 0x30:
                continue
            cursor = 0
            tag_oid, oid, cursor = _der_tlv(extension, cursor)
            tag_data, data, cursor = _der_tlv(extension, cursor)
            if tag_data == 0x01:
                tag_data, data, cursor = _der_tlv(extension, cursor)
            if tag_oid == 0x06 and oid == OID_SAN and tag_data == 0x04:
                sans = _parse_sans(data)
    subject_name = _parse_name(subject)
    issuer_name = _parse_name(issuer)
    not_after = dates[1] if len(dates) > 1 else ''
    return dict(subject_cn=subject_name.get('CN', ''), subject_org=subject_name.get('O', ''),
                issuer_cn=issuer_name.get('CN', ''), issuer_org=issuer_name.get('O', ''),
                sans=sans, not_before=dates[0] if dates else '', not_after=not_after,
                expired=bool(not_after) and _certificate_time(not_after) < time.time())


def tls_info(ip, port, hostname='', timeout=TIMEOUT):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((ip, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=hostname or None) as stream:
            der = stream.getpeercert(binary_form=True) or b''
            info = dict(version=stream.version(), cipher=(stream.cipher() or ('',))[0],
                        fingerprint=hashlib.sha256(der).hexdigest() if der else '')
            try:
                info.update(parse_certificate(der))
            except (ValueError, IndexError, UnicodeDecodeError, struct.error):
                info['parse_error'] = 'Certificado no interpretable'
            return info


def tls_versions(ip, port, hostname='', timeout=TIMEOUT):
    """Qué versiones acepta el servicio. No negocia cifrados ni envía datos."""
    supported = []
    for label, version in (('TLS 1.0', ssl.TLSVersion.TLSv1), ('TLS 1.1', ssl.TLSVersion.TLSv1_1),
                           ('TLS 1.2', ssl.TLSVersion.TLSv1_2), ('TLS 1.3', ssl.TLSVersion.TLSv1_3)):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.minimum_version = version
            context.maximum_version = version
            context.set_ciphers('DEFAULT:@SECLEVEL=0')
        except (ssl.SSLError, ValueError):
            continue
        try:
            with socket.create_connection((ip, port), timeout=timeout) as raw:
                with context.wrap_socket(raw, server_hostname=hostname or None):
                    supported.append(label)
        except (OSError, ssl.SSLError, ValueError):
            continue
    return supported


def _smb2_packet():
    dialects = tuple(SMB2_DIALECTS)
    body = struct.pack('<HHHHI', 36, len(dialects), 1, 0, 0) + b'\x00' * 16 + struct.pack('<Q', 0)
    body += b''.join(struct.pack('<H', dialect) for dialect in dialects)
    header = (b'\xfeSMB' + struct.pack('<HH', 64, 0) + struct.pack('<I', 0)
              + struct.pack('<HH', 0, 1) + struct.pack('<I', 0) + struct.pack('<I', 0)
              + struct.pack('<Q', 0) + struct.pack('<II', 0, 0) + struct.pack('<Q', 0) + b'\x00' * 16)
    message = header + body
    return b'\x00' + len(message).to_bytes(3, 'big') + message


def _smb1_packet():
    dialects = b'\x02PC NETWORK PROGRAM 1.0\x00\x02LANMAN1.0\x00\x02NT LM 0.12\x00'
    header = (b'\xffSMB' + b'\x72' + struct.pack('<I', 0) + b'\x18' + struct.pack('<H', 0xC001)
              + struct.pack('<H', 0) + b'\x00' * 8 + struct.pack('<H', 0) + struct.pack('<HHHH', 0, 0, 0, 0))
    message = header + b'\x00' + struct.pack('<H', len(dialects)) + dialects
    return b'\x00' + len(message).to_bytes(3, 'big') + message


def _recv_exact(stream, size):
    data = b''
    while len(data) < size:
        chunk = stream.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    return data


def _exchange(ip, port, payload, timeout, limit=8192):
    """SMB sobre TCP usa una cabecera de transporte de 4 bytes con la longitud."""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as stream:
            stream.settimeout(timeout)
            stream.sendall(payload)
            header = _recv_exact(stream, 4)
            if len(header) < 4 or header[0] != 0:
                return header
            length = int.from_bytes(header[1:4], 'big')
            if not 0 < length <= limit:
                return header
            return header + _recv_exact(stream, length)
    except OSError:
        return b''


def smb_negotiate(ip, port=445, timeout=TIMEOUT):
    """Negociación SMB sin sesión: dialecto ofrecido y firma obligatoria o no."""
    result = dict(smb1=False, smb2=False, dialect='', signing='', Detalle='')
    message = _exchange(ip, port, _smb2_packet(), timeout)[4:]
    if message[:4] == b'\xfeSMB' and len(message) >= 74:
        status = int.from_bytes(message[8:12], 'little')
        security_mode = int.from_bytes(message[66:68], 'little')
        revision = int.from_bytes(message[68:70], 'little')
        result['smb2'] = status == 0 and revision != 0xFFFF
        result['dialect'] = SMB2_DIALECTS.get(revision, f'0x{revision:04x}')
        result['signing'] = ('required' if security_mode & 0x02
                             else 'enabled' if security_mode & 0x01 else 'disabled')
        result['Detalle'] = (f"SMB2 · {result['dialect']} · "
                             f"firma {result['signing'] or 'desconocida'}")
    message = _exchange(ip, port, _smb1_packet(), timeout)[4:]
    if message[:4] == b'\xffSMB' and len(message) >= 9:
        result['smb1'] = int.from_bytes(message[5:9], 'little') == 0
        state = 'SMB1 responde' if result['smb1'] else 'SMB1 rechazado'
        result['Detalle'] = f"{result['Detalle']} · {state}".strip(' ·')
    return result


def _issue(port, rule, severity, evidence, remedy, group, reference=''):
    return dict(Puerto=port, Regla=rule, Prioridad=severity, Evidencia=evidence[:1000],
                Recomendacion=remedy, Grupo=group, Confianza='Comprobación directa',
                Referencia=reference)


def fingerprint_host(ip, ports, hostname='', cancel=None, timeout=TIMEOUT):
    services, issues, completed, cpes, seen = [], [], [], [], set()

    def collect(port, vendor, product, version, evidence):
        if not (product and version):
            return
        cpe = build_cpe(vendor, product, version)
        if cpe in seen:
            return
        seen.add(cpe)
        cpes.append(dict(cpe=cpe, Puerto=port, Producto=product, Version=version,
                         Evidencia=evidence[:300]))

    for port in sorted(set(ports)):
        if cancel and cancel.is_set():
            break
        entry = dict(Puerto=port, Servicio=service_name(port), Vendor='',
                     Producto='', Version='', Detalle='')
        if port in GREETING_PORTS:
            entry.update(_banner_entry(port, grab_banner(ip, port, timeout)))
            collect(port, entry['Vendor'], entry['Producto'], entry['Version'], entry['Detalle'])
        if port in HTTP_PORTS or port in TLS_PORTS:
            try:
                meta = http_metadata(ip, port, port in TLS_PORTS, hostname, timeout)
            except PROBE_ERRORS:
                meta = None
            if meta:
                if meta['title']:
                    entry['Detalle'] = f"{entry['Detalle']} · título: {meta['title']}".strip(' ·')
                for label, source in (('servidor', meta['server']), ('tecnología', meta['powered_by'])):
                    if not source:
                        continue
                    found = identify_text(source)
                    collect(port, found['Vendor'], found['Producto'], found['Version'], source)
                    if found['Producto'] and (not entry['Producto'] or
                                              (not entry['Version'] and found['Version'])):
                        entry.update(found)
                    entry['Detalle'] = f"{entry['Detalle']} · {label}: {source[:120]}".strip(' ·')
        if port in TLS_PORTS:
            try:
                info = tls_info(ip, port, hostname, timeout)
            except PROBE_ERRORS:
                info = None
            if info:
                completed.append(f'tls:{port}')
                parts = [info['version'], info['cipher']]
                if info.get('subject_cn'):
                    parts.append(f"CN={info['subject_cn']}")
                if info.get('issuer_cn') and info['issuer_cn'] != info.get('subject_cn'):
                    parts.append(f"emisor={info['issuer_cn']}")
                if info.get('sans'):
                    parts.append(f"SAN={len(info['sans'])}")
                entry['Detalle'] = f"{entry['Detalle']} · {' · '.join(p for p in parts if p)}".strip(' ·')
                if info.get('expired'):
                    issues.append(_issue(port, 'Certificado TLS caducado', 'Media',
                        f"El certificado presenta notAfter={info.get('not_after')} en el pasado. "
                        'La caducidad no demuestra por sí sola una vulnerabilidad explotable.',
                        'Renueva el certificado y revisa la sincronización de hora del equipo.',
                        f'tls:{port}', 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'))
                versions = tls_versions(ip, port, hostname, timeout) if not (cancel and cancel.is_set()) else []
                if versions:
                    completed.append(f'tls_versions:{port}')
                    entry['Detalle'] = f"{entry['Detalle']} · versiones: {', '.join(versions)}".strip(' ·')
                    weak = [label for label in versions if label in ('TLS 1.0', 'TLS 1.1')]
                    if weak:
                        issues.append(_issue(port, f"{', '.join(weak)} aceptado", 'Media',
                            f"El servicio completó un handshake con {', '.join(weak)}. "
                            'Se observó soporte, no se explotó ninguna conexión.',
                            'Deshabilita TLS 1.0/1.1 y permite sólo TLS 1.2 o superior; comprueba antes los clientes compatibles.',
                            f'tls:{port}', 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'))
        if port == 445:
            smb = smb_negotiate(ip, port, timeout)
            if smb['Detalle']:
                completed.append(f'smb:{port}')
                entry['Detalle'] = f"{entry['Detalle']} · {smb['Detalle']}".strip(' ·')
            if smb['smb1']:
                issues.append(_issue(port, 'SMBv1 responde a la negociación', 'Alta',
                    'El servicio negoció SMB1. La negociación no abre sesión ni confirma un exploit; '
                    'SMBv1 carece de las protecciones de SMB2/3 y suele estar deshabilitado.',
                    'Deshabilita SMBv1 en el servidor y verifica que no lo requiera ningún equipo antiguo. '
                    'Prioriza SMB3 con firma y cifrado.',
                    f'smb:{port}', 'https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3'))
            if smb['signing'] and smb['signing'] != 'required':
                issues.append(_issue(port, 'SMB sin firma obligatoria', 'Media',
                    f"La negociación SMB2 indica firma '{smb['signing']}' (no obligatoria). "
                    'Esto habilita escenarios de relay si hay otros factores; no es una explotación confirmada.',
                    'Exige firma SMB en el servidor y revisa si algún cliente antiguo depende de no firmar.',
                    f'smb:{port}', 'https://learn.microsoft.com/windows-server/storage/file-server/smb-signing-overview'))
        if entry['Producto'] and entry['Version']:
            collect(port, entry['Vendor'], entry['Producto'], entry['Version'], entry['Detalle'])
        if any(entry[key] for key in ('Producto', 'Detalle')):
            services.append(entry)
    cpes.sort(key=lambda item: (CPE_PRIORITY.get(item['Puerto'], 3), item['Puerto']))
    return dict(services=services, cpes=cpes, issues=issues, completed=completed)
