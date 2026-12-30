"""Telemetría defensiva acotada; descubrimiento local explícito sin dependencias extra."""
from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor
import errno
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import threading
import time
import uuid
import copy

import psutil
from device_registry import DeviceRegistry, normalize_mac
from audit import AUDIT_PORTS, validate_hostname, run_audit, reconcile

PRIVATE = tuple(ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
CHECK_PORTS = (21, 22, 23, 53, 80, 139, 443, 445, 3389, 5900, 8080, 8443)
def port_profiles():
    return {
        'Comunes (12)': tuple(CHECK_PORTS),
        'Extendidos (Top 100)': (
            21,22,23,25,53,80,110,111,135,139,143,443,445,465,587,993,995,1433,1521,1723,3306,
            3389,5900,6379,8080,8443,27017,20,69,88,123,137,138,161,389,636,3268,3269,2049,5432,
            5672,5901,5985,5986,8000,8008,8081,8888,9000,9090,9200,9418,11211,15672,27018,27019,
            5000,5001,1883,8883,2375,2376,6443,10250,3000,3001,4444,5060,554,631,873,1194,2048,
            2082,2083,2086,2087,2095,2096,3128,3690,4443,4899,50000,2222,5357,9100,49152,49153,49154
        ),
    }

PORT_PROFILES = port_profiles()
SERVICES = {21:'FTP',22:'SSH',23:'Telnet',53:'DNS',80:'HTTP',135:'RPC',139:'NetBIOS',443:'HTTPS',445:'SMB',1433:'SQL Server',3306:'MySQL',3389:'RDP',5900:'VNC',6379:'Redis',8080:'HTTP alternativo',8443:'HTTPS alternativo',27017:'MongoDB',123:'NTP',5353:'mDNS',1900:'SSDP'}
PORT_RISKS = {
    21: ('Revisar', 'FTP: servicio sin cifrado habitual; verifica si es necesario.'),
    23: ('Revisar', 'Telnet: servicio sin cifrado habitual; prefiere SSH.'),
    135: ('Revisar', 'RPC: superficie de administración Windows; limita exposición.'),
    139: ('Revisar', 'NetBIOS: exposición heredada; deshabilita si no se usa.'),
    445: ('Revisar', 'SMB: verifica parches, SMBv1 deshabilitado y acceso limitado.'),
    1433: ('Revisar', 'SQL Server: base de datos expuesta; restringe acceso de red.'),
    3306: ('Revisar', 'MySQL: base de datos expuesta; restringe acceso de red.'),
    3389: ('Revisar', 'RDP: acceso remoto; verifica NLA, parches y restricciones.'),
    5900: ('Revisar', 'VNC: acceso remoto; verifica autenticación y cifrado.'),
    6379: ('Revisar', 'Redis: servicio sensible; no debe quedar expuesto sin control.'),
    27017: ('Revisar', 'MongoDB: base de datos expuesta; restringe acceso de red.'),
}
PORT_ATTACKS = {
    21: ['Fuerza bruta de credenciales', 'Captura de credenciales/tráfico en claro', 'Abuso de acceso anónimo si existe'],
    22: ['Fuerza bruta de credenciales', 'Uso de claves débiles o configuración SSH insegura'],
    23: ['Captura de credenciales en claro', 'Secuestro de sesión', 'Movimiento lateral'],
    25: ['Abuso de relay/spam si está mal configurado', 'Enumeración de usuarios'],
    53: ['Amplificación/abuso DNS si es recursivo abierto', 'Exposición de zona o información interna'],
    80: ['Explotación de vulnerabilidades web', 'Robo de sesión por falta de HTTPS', 'Fuerza bruta en paneles'],
    110: ['Captura de credenciales en claro', 'Fuerza bruta de buzones'],
    135: ['Enumeración RPC', 'Explotación de vulnerabilidades de servicios Windows expuestos'],
    139: ['Enumeración NetBIOS', 'Exposición de información del sistema'],
    143: ['Captura de credenciales en claro', 'Fuerza bruta de buzones'],
    443: ['Explotación de vulnerabilidades web/TLS', 'Ataques a aplicaciones detrás de HTTPS'],
    445: ['Movimiento lateral', 'Ransomware/worms si SMB vulnerable', 'Fuerza bruta o abuso de recursos compartidos'],
    1433: ['Fuerza bruta SQL', 'Exfiltración/modificación de datos si credenciales débiles'],
    1521: ['Fuerza bruta de base de datos', 'Abuso de servicios Oracle expuestos'],
    3306: ['Fuerza bruta MySQL', 'Exfiltración/modificación de datos por credenciales débiles'],
    3389: ['Fuerza bruta RDP', 'Explotación de vulnerabilidades RDP', 'Acceso remoto no autorizado'],
    5432: ['Fuerza bruta PostgreSQL', 'Exposición de base de datos por configuración débil'],
    5900: ['Fuerza bruta VNC', 'Acceso remoto no autorizado por autenticación/cifrado débil'],
    6379: ['Acceso no autenticado a datos', 'Abuso de configuración insegura para impacto en el host'],
    8080: ['Explotación de apps/admin panels web', 'Acceso a servicios internos mal protegidos'],
    8443: ['Explotación de apps/admin panels web', 'Ataques a interfaces de administración HTTPS'],
    27017: ['Acceso no autorizado a datos', 'Exfiltración/borrado por autenticación débil'],
}
EXPOSURE_LEVELS = ['Muy expuesto', 'Expuesto', 'Moderado', 'Bajo', 'Sin exposición observada']


def local_networks():
    result = []
    stats = psutil.net_if_stats()
    for name, addresses in psutil.net_if_addrs().items():
        if name not in stats or not stats[name].isup:
            continue
        for addr in addresses:
            if addr.family != socket.AF_INET or not addr.netmask:
                continue
            interface = ipaddress.ip_interface(f'{addr.address}/{addr.netmask}')
            if any(interface.ip in net for net in PRIVATE):
                result.append(dict(interface=name, ip=str(interface.ip), network=str(interface.network)))
    return result


def validate_network(value):
    net = ipaddress.ip_network(value, strict=False)
    if net.version != 4 or net.num_addresses > 256 or not any(net.subnet_of(n) for n in PRIVATE):
        raise ValueError('Selecciona una subred IPv4 privada de hasta 256 direcciones (/24 o menor).')
    if not any(net.subnet_of(ipaddress.ip_network(row['network'])) for row in local_networks()):
        raise ValueError('La subred debe pertenecer a un adaptador local activo.')
    return net


def parse_neighbors(output):
    """Acepta arp -a (Windows/macOS) e ip neigh (Linux), sin depender del idioma."""
    rows = []
    for line in output.splitlines():
        ip = re.search(r'(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])', line)
        mac = re.search(r'\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b', line)
        if ip and mac:
            try:
                address = ipaddress.IPv4Address(ip.group())
                normalized = mac.group().replace('-', ':').lower()
                if not address.is_multicast and not address.is_unspecified and normalized not in ('00:00:00:00:00:00','ff:ff:ff:ff:ff:ff'):
                    rows.append((str(address), normalized))
            except ValueError:
                pass
    return rows


class NetworkSecurity:
    MAX_DEVICES = 1024
    MAX_CONNECTIONS = 4096

    def __init__(self, registry_path=None):
        self.lock = threading.RLock()
        self.registry = DeviceRegistry(registry_path)
        self.devices = OrderedDict()
        self.connections = OrderedDict()
        self.dns = deque(maxlen=1000)
        self.alerts = deque(maxlen=500)
        self._dedup = OrderedDict()
        self._syn = OrderedDict()
        self._networks = [ipaddress.ip_network(row['network']) for row in local_networks()]
        self._own = {addr.address.split('%')[0] for addrs in psutil.net_if_addrs().values()
                     for addr in addrs if addr.family in (socket.AF_INET, socket.AF_INET6)}
        self._job = None
        self._cancel = threading.Event()
        self.job_status = dict(running=False, message='Sin tareas activas', progress=0, total=0, error=None)
        self.port_results = []
        self._custom_port_profiles = {}
        self.port_scans = OrderedDict()
        self.auto_scan_enabled = True
        self.auto_scan_interval = 300
        self.auto_scan_max_hosts = 8
        self._last_auto_scan = 0.0
        self._auto_scan_cursor = 0
        self.audit_reports = OrderedDict(
            (report['ip'], report) for report in self.registry.list_audits()
        )

    def refresh_context(self):
        """Actualizar adaptadores antes de acciones, sin depender de la LAN al abrir la app."""
        networks = [ipaddress.ip_network(row['network']) for row in local_networks()]
        own = {addr.address.split('%')[0] for addrs in psutil.net_if_addrs().values()
               for addr in addrs if addr.family in (socket.AF_INET, socket.AF_INET6)}
        with self.lock:
            self._networks, self._own = networks, own
            for row in self.devices.values():
                row['Tipo'] = 'Este equipo' if row['IP'] in own else 'LAN' if self.is_lan(row['IP']) else 'Externo'
        self._maybe_auto_scan()

    def _exposure_for_ip(self, ip):
        scan = self.port_scans.get(ip, {})
        open_rows = [r for r in scan.get('results', []) if r.get('Estado') == 'Abierto']
        ports = sorted({int(r['Puerto']) for r in open_rows})
        score = 0
        attacks = []
        for port in ports:
            if port in PORT_RISKS:
                score += 30
            elif port in (22, 25, 53, 80, 110, 143, 443, 8080, 8443):
                score += 12
            else:
                score += 6
            for attack in PORT_ATTACKS.get(port, [f'Exposición del servicio en puerto {port}; validar autenticación/parcheo']):
                if attack not in attacks:
                    attacks.append(attack)
        score += max(0, len(ports) - 3) * 3
        score = min(100, score)
        if not ports:
            level = 'Sin exposición observada'
        elif score >= 70 or any(p in (23, 445, 3389, 6379, 27017) for p in ports):
            level = 'Muy expuesto'
        elif score >= 40 or len(ports) >= 4:
            level = 'Expuesto'
        elif score >= 15:
            level = 'Moderado'
        else:
            level = 'Bajo'
        return dict(level=level, score=score, open_ports=ports, attacks=attacks[:8], scan=scan)

    def _metadata(self, row):
        address = ipaddress.ip_address(row['IP'])
        network = next((net for net in sorted(self._networks, key=lambda net: -net.prefixlen)
                        if net.version == address.version and address in net), None)
        record = self.registry.get(str(network), row['IP'], row['MAC']) if network else None
        exposure = self._exposure_for_ip(row['IP'])
        return dict(Nombre=record['name'] if record else '', Notas=record['notes'] if record else '',
                    Reconocido=bool(record and record['recognized']), Subred=str(network) if network else '',
                    Identificacion='MAC + subred' if row['MAC'] else 'Sólo IP (débil)',
                    Exposicion=exposure['level'], Riesgo_score=exposure['score'],
                    Puertos_abiertos=exposure['open_ports'], Posibles_ataques=exposure['attacks'])

    def save_device(self, ip, name, notes='', recognized=False):
        with self.lock:
            row = self.devices.get(ip)
            if row is None or not self.is_lan(ip):
                raise ValueError('Selecciona un dispositivo de la LAN observada.')
            meta = self._metadata(row)
            self.registry.save(meta['Subred'], ip, row['MAC'], name, notes, recognized)
            if recognized:
                self._resolve_new_device(ip)

    def _resolve_new_device(self, ip):
        for alert in self.alerts:
            if alert['Regla'] == 'Dispositivo nuevo' and alert['IP'] == ip and alert['Estado'] == 'Pendiente':
                alert.update(Estado='Reconocido', Revisada=time.time())

    def review_alert(self, alert_id):
        with self.lock:
            for alert in self.alerts:
                if alert['ID'] == alert_id:
                    alert.update(Estado='Revisada', Revisada=time.time())
                    return True
            return False

    def is_lan(self, ip):
        try:
            address = ipaddress.ip_address(ip)
            if address.version == 6:
                return not address.is_multicast and not address.is_unspecified and (
                    address.is_link_local or (address.is_private and not address.is_loopback)
                )
            return any(address in net for net in self._networks)
        except ValueError:
            return False

    def _alert(self, rule, subject, severity, message):
        now = time.monotonic()
        key = (rule, subject)
        if now - self._dedup.get(key, -1000) < 60:
            return
        self._dedup[key] = now
        self._dedup.move_to_end(key)
        while len(self._dedup) > 2048:
            self._dedup.popitem(last=False)
        self.alerts.appendleft(dict(ID=uuid.uuid4().hex, Hora=time.time(), Nivel=severity,
                                   Regla=rule, IP=subject, Detalle=message, Estado='Pendiente', Revisada=None))

    def observe_device(self, ip, mac='', source='Tráfico IPv4', confirmed=True):
        try:
            address = ipaddress.ip_address(str(ip).split('%')[0])
        except ValueError:
            return
        if address.is_multicast or address.is_unspecified or (
            address.version == 4 and any(address == net.broadcast_address for net in self._networks)
        ):
            return
        ip = str(address)
        with self.lock:
            new = ip not in self.devices
            if new:
                self.devices[ip] = dict(IP=ip, MAC='', Tipo='Este equipo' if ip in self._own else 'LAN' if self.is_lan(ip) else 'Externo',
                    Fuente=source, Primero=time.time(), Ultimo=time.time(), Confirmado=None, Bytes=0)
            entry = self.devices[ip]
            mac = normalize_mac(mac)
            if mac:
                if entry['MAC'] and entry['MAC'] != mac and self.is_lan(ip):
                    self._alert('Cambio de MAC', ip, 'Revisar', f"{entry['MAC']} → {mac}. Puede ser DHCP, MAC aleatoria o cambio de equipo.")
                entry['MAC'] = mac
            entry.update(Ultimo=time.time(), Fuente=source)
            first_confirmation = entry['Confirmado'] is None and confirmed and not source.startswith('Caché')
            if confirmed and not source.startswith('Caché'):
                entry['Confirmado'] = time.time()
            # Las lecturas sin MAC no heredan reconocimiento de una MAC guardada.
            # Si ARP aporta la identidad después, resolver el aviso provisional.
            if self.is_lan(ip) and ip not in self._own:
                if self._metadata(entry)['Reconocido']:
                    self._resolve_new_device(ip)
                elif first_confirmation:
                    self._alert('Dispositivo nuevo', ip, 'Info', 'Identidad todavía no reconocida. Puede faltar su MAC; no implica intrusión.')
            self.devices.move_to_end(ip)
            while len(self.devices) > self.MAX_DEVICES:
                self.devices.popitem(last=False)

    def observe_packet(self, src, dst, sport, dport, proto, length, syn=False, ack=False):
        now = time.monotonic()
        with self.lock:
            self.observe_device(src, source='Tráfico IPv6' if ':' in str(src) else 'Tráfico IPv4')
            if dst != src:
                dst_src = 'Destino IPv6 (sin confirmar)' if ':' in str(dst) else 'Destino IPv4 (sin confirmar)'
                self.observe_device(dst, source=dst_src, confirmed=False)
            for ip in {src, dst}:
                if ip in self.devices:
                    self.devices[ip]['Bytes'] += length
            key = (src, dst, sport, dport, proto)
            row = self.connections.setdefault(key, dict(Origen=src, Destino=dst, Puerto_origen=sport,
                Puerto_destino=dport, Protocolo=proto.upper(), Servicio=SERVICES.get(dport, 'Otro'),
                Bytes=0, Paquetes=0, Ultimo=time.time()))
            row['Bytes'] += length
            row['Paquetes'] += 1
            row['Ultimo'] = time.time()
            self.connections.move_to_end(key)
            while len(self.connections) > self.MAX_CONNECTIONS:
                self.connections.popitem(last=False)
            # Sólo SYN sin ACK: no confundir respuestas de puertos efímeros con barridos.
            if syn and not ack:
                pair = (src, dst)
                ports = self._syn.setdefault(pair, OrderedDict())
                ports[dport] = now
                ports.move_to_end(dport)
                while ports and next(iter(ports.values())) < now - 10:
                    ports.popitem(last=False)
                while len(ports) > 128:
                    ports.popitem(last=False)
                self._syn.move_to_end(pair)
                while len(self._syn) > 512:
                    self._syn.popitem(last=False)
                if len(ports) >= 20:
                    self._alert('Posible barrido TCP', src, 'Revisar', f'{len(ports)} puertos de {dst} en 10 s; verifica si es una herramienta autorizada.')
            if dport in PORT_RISKS and self.is_lan(src):
                sev, msg = PORT_RISKS[dport]
                self._alert('Servicio sensible observado', src, sev, f'Tráfico hacia {dst}:{dport} ({SERVICES.get(dport, dport)}). {msg} El puerto no confirma contenido ni vulnerabilidad.')

    def observe_dns(self, client, domain, response):
        with self.lock:
            self.dns.appendleft(dict(Hora=time.time(), Cliente=client, Dominio=str(domain)[:253],
                                     Tipo='Respuesta' if response else 'Consulta'))

    def snapshot(self):
        with self.lock:
            now = time.time()
            devices = [dict(row, **self._metadata(row), Presencia_reciente=bool(row['Confirmado'] and now-row['Confirmado'] < 120))
                       for row in self.devices.values()]
            port_scans = {ip: copy.deepcopy(scan) for ip, scan in self.port_scans.items()}
            return dict(devices=devices, connections=[dict(r) for r in self.connections.values()],
                        dns=[dict(r) for r in self.dns], alerts=[dict(r) for r in self.alerts], job=dict(self.job_status),
                        ports=[dict(r) for r in self.port_results], registry=self.registry.list_records(),
                        registry_error=self.registry.error, audits=copy.deepcopy(list(self.audit_reports.values())),
                        port_scans=port_scans, auto_scan=dict(enabled=self.auto_scan_enabled,
                        interval=self.auto_scan_interval, max_hosts=self.auto_scan_max_hosts,
                        last=self._last_auto_scan))

    def _launch(self, target, total):
        with self.lock:
            if self._job and self._job.is_alive():
                return False
            self._cancel.clear()
            self.job_status = dict(running=True, message='Iniciando', progress=0, total=total, error=None)
            def run():
                try:
                    target()
                except Exception as exc:
                    with self.lock:
                        self.job_status['error'] = str(exc)
                finally:
                    with self.lock:
                        self.job_status.update(running=False, message='Cancelado' if self._cancel.is_set() else 'Finalizado')
            self._job = threading.Thread(target=run, name='network-discovery', daemon=True)
            self._job.start()
            return True

    def cancel(self, wait=False):
        self._cancel.set()
        if wait and self._job:
            self._job.join(timeout=6)

    def clear(self):
        self.cancel(wait=True)
        with self.lock:
            if self._job and self._job.is_alive():
                return False
            self.devices.clear()
            self.connections.clear()
            self.dns.clear()
            self.alerts.clear()
            self._syn.clear()
            self._dedup.clear()
            self.port_results.clear()
            self.port_scans.clear()
            self._last_auto_scan = 0.0
            self._auto_scan_cursor = 0
            self.audit_reports.clear()
            self.job_status = dict(running=False, message='Sin tareas activas', progress=0, total=0, error=None)
            return True

    def start_discovery(self, cidr):
        self.refresh_context()
        network = validate_network(cidr)
        hosts = [str(ip) for ip in network.hosts()]
        def ping(ip):
            if self._cancel.is_set():
                return
            command = ['ping', '-n', '1', '-w', '400', ip] if os.name == 'nt' else ['ping', '-c', '1', ip]
            try:
                result = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=1.5)
                success = result.returncode == 0 and (os.name != "nt" or re.search(r"ttl[= ]\d+", result.stdout, re.I))
                if success:
                    self.observe_device(ip, source='Respuesta ICMP')
            except subprocess.TimeoutExpired:
                pass
            finally:
                with self.lock:
                    self.job_status['progress'] += 1
        def discover():
            if not shutil.which('ping'):
                raise RuntimeError('No se encontró ping en el sistema.')
            with self.lock:
                self.job_status['message'] = f'Descubriendo {network}'
            with ThreadPoolExecutor(max_workers=16) as pool:
                list(pool.map(ping, hosts))
            if self._cancel.is_set():
                return
            command = ['ip', 'neigh'] if shutil.which('ip') and os.name != 'nt' else ['arp', '-a']
            result = subprocess.run(command, capture_output=True, text=True, errors='replace', timeout=5)
            if result.returncode:
                raise RuntimeError(result.stderr.strip() or 'No se pudo leer la tabla de vecinos.')
            for ip, mac in parse_neighbors(result.stdout):
                if ipaddress.ip_address(ip) in network:
                    self.observe_device(ip, mac, 'Caché de vecinos (no confirma presencia actual)')
        return self._launch(discover, len(hosts))

    def set_auto_scan(self, enabled=None, interval=None, max_hosts=None):
        with self.lock:
            if enabled is not None:
                self.auto_scan_enabled = bool(enabled)
            if interval is not None:
                self.auto_scan_interval = max(60, min(3600, int(interval)))
            if max_hosts is not None:
                self.auto_scan_max_hosts = max(1, min(32, int(max_hosts)))

    def _auto_scan_targets(self):
        now = time.time()
        candidates = []
        for ip, row in self.devices.items():
            if row.get('Tipo') != 'LAN' or ip in self._own or not self.is_lan(ip):
                continue
            scan = self.port_scans.get(ip)
            age = now - scan['finished'] if scan and scan.get('finished') else float('inf')
            candidates.append((0 if scan is None else 1, age, ip))
        candidates.sort(key=lambda item: (item[0], -item[1], item[2]))
        ordered = [ip for _, _, ip in candidates]
        if not ordered:
            return []
        start = self._auto_scan_cursor % len(ordered)
        rotated = ordered[start:] + ordered[:start]
        selected = rotated[:self.auto_scan_max_hosts]
        self._auto_scan_cursor = (start + len(selected)) % max(len(ordered), 1)
        return selected

    def _maybe_auto_scan(self):
        with self.lock:
            if not self.auto_scan_enabled or (self._job and self._job.is_alive()):
                return False
            if time.time() - self._last_auto_scan < self.auto_scan_interval:
                return False
            targets = self._auto_scan_targets()
            if not targets:
                return False
            self._last_auto_scan = time.time()
        return self.start_port_scan(targets, profile='Comunes (12)', reason='auto')

    def start_port_check(self, ip, profile='Extendidos (Top 100)', ports=None):
        return self.start_port_scan([ip], profile=profile, ports=ports, reason='manual')

    def start_port_scan(self, ips, profile='Extendidos (Top 100)', ports=None, reason='manual'):
        self.refresh_context()
        profiles = port_profiles()
        profiles.update(getattr(self, '_custom_port_profiles', {}))
        targets = []
        for ip in ips:
            address = ipaddress.IPv4Address(ip)
            if not self.is_lan(str(address)) or not any(address in n for n in PRIVATE) or str(address) in self._own:
                if reason != 'auto':
                    raise ValueError('Elige IPs privadas LAN observadas.')
                continue
            targets.append(str(address))
        targets = list(dict.fromkeys(targets))
        if not targets:
            if reason == 'auto':
                return False
            raise ValueError('No hay equipos LAN válidos para escanear.')
        selected_ports = ports if ports is not None else profiles.get(profile)
        if not selected_ports:
            raise ValueError('Selecciona un perfil de escaneo válido.')
        selected_ports = list(dict.fromkeys(int(p) for p in selected_ports))
        if not selected_ports:
            raise ValueError('Selecciona al menos un puerto.')
        if len(selected_ports) > 1024:
            raise ValueError('El escaneo está limitado a 1024 puertos por ejecución para evitar impacto en la red.')
        total = len(targets) * len(selected_ports)

        def probe(ip, port):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(0.35)
                    code = sock.connect_ex((ip, port))
                state = 'Abierto' if code == 0 else 'Cerrado' if code in (errno.ECONNREFUSED, 10061) else 'Sin respuesta / filtrado'
            except OSError:
                state = 'Sin respuesta / error'
            service = SERVICES.get(port, f'TCP/{port}')
            risk = PORT_RISKS.get(port, ('Info', 'Puerto abierto observado; valida servicio y necesidad.'))
            attacks = PORT_ATTACKS.get(port, ['Validar exposición, autenticación y parches del servicio.']) if state == 'Abierto' else []
            return dict(IP=ip, Puerto=port, Servicio=service, Estado=state, Riesgo=risk[0] if state == 'Abierto' else '',
                        Nota=risk[1] if state == 'Abierto' else '', Posibles_ataques=attacks, Hora=time.time())

        def check():
            batch = []
            with self.lock:
                self.port_results = []
                label = 'automático' if reason == 'auto' else 'manual'
                self.job_status['message'] = f'Escaneo TCP {label} ({profile}) {len(targets)} host(s)'
            with ThreadPoolExecutor(max_workers=64) as pool:
                futures = [pool.submit(probe, ip, port) for ip in targets for port in selected_ports]
                for future in futures:
                    if self._cancel.is_set():
                        break
                    row = future.result()
                    with self.lock:
                        batch.append(row)
                        self.port_results.append(row)
                        self.job_status['progress'] += 1
                        if row['Estado'] == 'Abierto' and row['Puerto'] in PORT_RISKS:
                            sev, msg = PORT_RISKS[row['Puerto']]
                            self._alert('Puerto sensible expuesto', f"{row['IP']}:{row['Puerto']}", sev,
                                        f"{row['IP']}:{row['Puerto']} {row['Servicio']}. {msg}")
            with self.lock:
                finished = time.time()
                by_ip = {ip: [] for ip in targets}
                for row in batch:
                    by_ip.setdefault(row['IP'], []).append(row)
                for ip, results in by_ip.items():
                    open_rows = [r for r in results if r['Estado'] == 'Abierto']
                    self.port_scans[ip] = dict(ip=ip, profile=profile, reason=reason, started=finished, finished=finished,
                                               total=len(selected_ports), open_count=len(open_rows), results=results)
                    self.port_scans[ip]['exposure'] = self._exposure_for_ip(ip)
                self._last_auto_scan = finished if reason == 'auto' else self._last_auto_scan
        return self._launch(check, total)

    def export_json(self):
        return json.dumps(self.snapshot(), ensure_ascii=False, indent=2)

    def start_audit(self, ip, hostname='', cve=True):
        self.refresh_context()
        address = ipaddress.IPv4Address(ip)
        hostname = validate_hostname(hostname)
        if not self.is_lan(ip) or not any(address in n for n in PRIVATE):
            raise ValueError('La auditoría requiere una IP privada de una red local conectada.')
        if any(address in (net.network_address, net.broadcast_address) for net in self._networks if address in net and net.prefixlen < 31):
            raise ValueError('Selecciona un host, no la dirección de red o broadcast.')
        with self.lock:
            if ip not in self.devices:
                raise ValueError('Descubre o captura el equipo primero para incorporarlo al inventario.')
            identity = (self._metadata(self.devices[ip])['Subred'], self.devices[ip]['MAC'])
        def progress(port):
            with self.lock:
                self.job_status.update(progress=self.job_status['progress'] + 1,
                                       message=f'Auditoría {ip} · puerto {port}')
        def check():
            with self.lock:
                self.job_status['message'] = f'Auditando {ip}'
            result = run_audit(ip, hostname, self._cancel, progress, cve=cve)
            with self.lock:
                previous = self.audit_reports.get(ip)
                if previous and (previous.get('identity') != identity or previous.get('hostname') != hostname):
                    previous = None
                result = reconcile(previous, result)
                result['identity'] = identity
                self.audit_reports[ip] = result
                self.audit_reports.move_to_end(ip)
                while len(self.audit_reports) > 16:
                    self.audit_reports.popitem(last=False)
                self.registry.save_audit(result)
        return self._launch(check, len(AUDIT_PORTS))

    def update_finding(self, ip, finding_id, state, note=''):
        if state not in ('Pendiente', 'En progreso', 'Mitigado por usuario', 'Falso positivo / aceptado') or len(note) > 500:
            raise ValueError('Estado no válido o nota superior a 500 caracteres.')
        with self.lock:
            for row in self.audit_reports.get(ip, {}).get('findings', []):
                if row['ID'] == finding_id:
                    row.update(Gestion=state, Nota=note.strip())
                    self.registry.save_audit(self.audit_reports[ip])
                    return True
            return False
