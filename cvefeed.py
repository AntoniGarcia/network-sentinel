"""Correlación de CPE candidatos con NVD 2.0.

No descarga exploits ni ejecuta nada. Sin clave de API NVD limita a 5
peticiones cada 30 s, así que cada auditoría consulta pocos CPE. Una
coincidencia por versión es un CVE candidato, no una explotación confirmada.
"""
import json
import os
import re
import time
import urllib.parse
import urllib.request

NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
USER_AGENT = 'NetworkSentinel/1.0 (auditoria LAN defensiva)'
CACHE_TTL = 86400
MAX_CACHE = 128
DEFAULT_INTERVAL = 6.0
MAX_CPES = 3
MAX_PER_CPE = 5
MAX_TOTAL = 20


def _sleep(seconds, cancel=None):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if cancel and cancel.is_set():
            return False
        time.sleep(max(0.0, min(0.2, deadline - time.monotonic())))
    return True


def _score(cve):
    score = 0.0
    for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        for metric in cve.get('metrics', {}).get(key) or []:
            try:
                score = max(score, float(metric['cvssData']['baseScore']))
            except (KeyError, TypeError, ValueError):
                continue
    return score


def extract(payload):
    cves = []
    for item in (payload or {}).get('vulnerabilities', [])[:50]:
        cve = item.get('cve') or {}
        identifier = cve.get('id')
        if not isinstance(identifier, str) or not re.fullmatch(r'CVE-\d{4}-\d{4,}', identifier):
            continue
        if cve.get('vulnStatus') == 'Rejected':
            continue
        references = [row.get('url', '') for row in cve.get('references') or [] if isinstance(row, dict)]
        description = next((row.get('value', '') for row in cve.get('descriptions') or []
                            if row.get('lang') == 'en'), '')
        cves.append(dict(
            id=identifier,
            score=_score(cve),
            kev=bool(cve.get('cisaExploitAdd')),
            exploit=any('exploit-db.com/exploits' in url for url in references),
            summary=(description or '')[:400],
            reference=(next((url for url in references if url.startswith('https://nvd.nist.gov/')), '')
                       or (references[0] if references else f'https://nvd.nist.gov/vuln/detail/{identifier}')),
        ))
    return cves


class NvdClient:
    def __init__(self, fetcher=None, interval=None, ttl=CACHE_TTL, max_entries=MAX_CACHE):
        self._fetcher = fetcher or self._http_fetch
        self._key = os.environ.get('NVD_API_KEY', '').strip()
        self._interval = interval if interval is not None else (0.7 if self._key else DEFAULT_INTERVAL)
        self._ttl = ttl
        self._max = max_entries
        self._last = 0.0
        self._cache = {}

    @property
    def enabled(self):
        value = os.environ.get('NETSENTINEL_OFFLINE', '').strip().lower()
        return value not in ('1', 'true', 'yes')

    def _http_fetch(self, cpe):
        url = (f'{NVD_URL}?virtualMatchString={urllib.parse.quote(cpe, safe="")}'
               '&resultsPerPage=50')
        request = urllib.request.Request(url, headers={'User-Agent': USER_AGENT})
        if self._key:
            request.add_header('apiKey', self._key)
        with urllib.request.urlopen(request, timeout=20) as response:
            return json.loads(response.read(2_000_000).decode('utf-8'))

    def lookup(self, cpe, cancel=None):
        if not self.enabled:
            return dict(status='disabled', cves=[])
        cached = self._cache.get(cpe)
        if cached and time.time() - cached[0] < self._ttl:
            return dict(status='ok', cves=cached[1])
        wait = self._interval - (time.time() - self._last)
        if wait > 0 and not _sleep(wait, cancel):
            return dict(status='cancelled', cves=[])
        if cancel and cancel.is_set():
            return dict(status='cancelled', cves=[])
        self._last = time.time()
        try:
            cves = extract(self._fetcher(cpe))
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            return dict(status='error', cves=[])
        self._cache[cpe] = (time.time(), cves)
        while len(self._cache) > self._max:
            self._cache.pop(next(iter(self._cache)))
        return dict(status='ok', cves=cves)


def _severity(cve):
    if cve['kev']:
        return 'Crítica' if cve['score'] >= 9 else 'Alta'
    if cve['score'] >= 9:
        return 'Crítica'
    if cve['score'] >= 7:
        return 'Alta'
    if cve['score'] >= 4:
        return 'Media'
    if cve['score'] > 0:
        return 'Baja'
    return 'Revisar'


def _issue(ip, item, cve):
    severity = _severity(cve)
    if cve['exploit'] and severity in ('Baja', 'Revisar', 'Media'):
        severity = 'Alta'
    confidence = ('CVE en catálogo KEV (explotación conocida)' if cve['kev']
                  else 'CVE candidato con exploit público referenciado' if cve['exploit']
                  else 'CVE candidato por versión, no confirmado')
    evidence = (f"{item['Producto']} {item['Version']} observado en el puerto {item['Puerto']}. "
                f"CPE candidato {item['cpe']}. CVSS {cve['score'] or 'no disponible'}. "
                f"{'En KEV. ' if cve['kev'] else ''}"
                f"{'Referencia a Exploit-DB en NVD. ' if cve['exploit'] else ''}{cve['summary']}")
    remedy = ('Confirma la versión con acceso autenticado y aplica la actualización o mitigación del '
              'fabricante. La coincidencia banner/CPE no demuestra explotabilidad: valida el vector '
              'en el laboratorio antes de actuar.')
    return dict(Puerto=item['Puerto'],
                Regla=f"CVE candidato {cve['id']} · {item['Producto']} {item['Version']}",
                Prioridad=severity, Evidencia=evidence[:1000], Recomendacion=remedy,
                Grupo=f"cve:{item['Puerto']}", Confianza=confidence, Referencia=cve['reference'])


def cve_issues(ip, cpes, nvd, cancel=None, max_cpes=MAX_CPES, max_per_cpe=MAX_PER_CPE, max_total=MAX_TOTAL):
    issues, seen, errors, consulted, total, ports = [], set(), 0, 0, 0, []
    known, cancelled, disabled = set(), False, 0
    for item in cpes[:max_cpes]:
        if cancel and cancel.is_set():
            cancelled = True
            break
        result = nvd.lookup(item['cpe'], cancel)
        if result['status'] == 'cancelled':
            cancelled = True
            break
        if result['status'] == 'disabled':
            disabled += 1
            continue
        if result['status'] != 'ok':
            errors += 1
            continue
        consulted += 1
        ports.append(item['Puerto'])
        known.update(cve['id'] for cve in result['cves'])
        ranked = sorted(result['cves'], key=lambda cve: (cve['kev'], cve['exploit'], cve['score']),
                        reverse=True)
        for cve in ranked[:max_per_cpe]:
            if cve['id'] in seen:
                continue
            seen.add(cve['id'])
            total += 1
            if len(issues) < max_total:
                issues.append(_issue(ip, item, cve))
    if cancelled:
        status = 'cancelled'
    elif disabled and not consulted:
        status = 'disabled'
    elif consulted and not errors:
        status = 'ok'
    elif consulted:
        status = 'partial'
    elif errors:
        status = 'error'
    else:
        status = 'skipped'
    return dict(issues=issues, status=status, consulted=consulted, offered=len(cpes),
                total=total, truncated=total > len(issues), ports=ports, ids=sorted(known))
