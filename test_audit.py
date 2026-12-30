"""Comprobaciones contra fixtures locales y fallos simulados, sin auditar la LAN."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import base64
import ipaddress
import re
import ssl
import struct
import threading
import unittest
from unittest.mock import MagicMock, patch

import cvefeed
import fingerprint
from audit import assess_http, finding, http_probe, reconcile, run_audit, validate_hostname
from security import NetworkSecurity

CERT_B64 = (
    'MIIDWTCCAkGgAwIBAgIQWbEGPh7kZrdGVxo8t9oKnjANBgkqhkiG9w0BAQsFADAgMR4wHAYDVQQDDBVOZXR3'
    'b3JrIFNlbnRpbmVsIFRlc3QwHhcNMjYxMjAxMjMyMjE1WhcNMzYxMjAxMjMzMjEzWjAgMR4wHAYDVQQDDBVO'
    'ZXR3b3JrIFNlbnRpbmVsIFRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDdhffKqQ90v5sr'
    'xy5KsB0EaDkERZviJxWwoSrwfXhselDscvWcHvacxJ9m9mOsCxaSbEqs4wHFd7/quRGGxroaaNn25qiErV++'
    'hl+MhkuPL/IQZYCQ6XIQud/s1Yw2Sks+wanfGXg0LNa7f0/gaZyKwj63tICyXqJLMg05FFDIxoIj8w3YTNGx'
    'J4+TXgVvHpcEtQtS/MQXms8tk8G4MlWoC79tbfDrPZ8iB9x6LfeCgCaaTIYDAmS//4c+UQIIyDi1S/MlXPkt'
    'efLxPD4XAIm19Tk2Cx3Q4qw6LrjKJcfNa/8/9pOZf7d+M30Pg2e9Hnz5SZ9PDZ8swf8qTdyyF3w1AgMBAAGj'
    'gY4wgYswDgYDVR0PAQH/BAQDAgWgMB0GA1UdJQQWMBQGCCsGAQUFBwMCBggrBgEFBQcDATA7BgNVHREENDAy'
    'ghVuZXR3b3JrLXNlbnRpbmVsLnRlc3SCGXd3dy5uZXR3b3JrLXNlbnRpbmVsLnRlc3QwHQYDVR0OBBYEFOfc'
    'V+pDnB9BZjhaqq8uWsFlxaEZMA0GCSqGSIb3DQEBCwUAA4IBAQAha+iamkZxUA98h0hXlIbkZxAnZYCoNo0O'
    'g7PKgFCCUfAsPLVtDlXfSJt1JWNjekawg94fRrJRuKy8HgObNSFBsKS59Tq8OAp/h86OuA+2MQ2sNXF6xxcz'
    'eGCyKfMsixQqjT9nDMhvV3NjqBFmVHON5ooRMj9FPydW91JMOp8cxn87ShyZkND0fXfVazKJjd+0Rir3rIw6'
    'suKxGnCjq2xjqXHcqnLpCKhEyRDWOJwc1P9Hi7XFmeOHRynZV5Z/eP8uJMzcxze8RiIEIP1ITKEAjboDwLCA'
    'TUtuBqdZD9jGm2f46owgmEMWkaf6zW03EhkG0DyfhA7qupP7bJYs6Rxc'
)


class Handler(BaseHTTPRequestHandler):
    requests = []

    def do_HEAD(self):
        type(self).requests.append(self.path)
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Set-Cookie', 'secret=do-not-export')
        self.end_headers()

    def log_message(self, *args):
        pass


class TitleHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'<html><head><title>Panel  de   prueba</title></head><body>x</body></html>'
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Server', 'nginx/1.24.0')
        self.send_header('Set-Cookie', 'session=do-not-export')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class AuditTests(unittest.TestCase):
    def test_hostname_cannot_inject_headers_or_change_connection(self):
        self.assertEqual(validate_hostname('Router.Home.'), 'router.home')
        for value in ('https://host/', 'host:443', 'a\r\nHost: evil', 'user@host', '../router'):
            with self.assertRaises(ValueError):
                validate_hostname(value)

    def test_real_head_request_and_bounded_evidence(self):
        Handler.requests = []
        server = HTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            response = http_probe('127.0.0.1', port, hostname='router.home')
            self.assertEqual(response['status'], 200)
            self.assertNotIn('set-cookie', response['headers'])
            with patch('audit.HTTP_PORTS', (port,)):
                report = run_audit('127.0.0.1', ports=(port,))
            self.assertIn(f'http_html:{port}', report['completed_groups'])
            self.assertTrue(any('nosniff' in row['Regla'] for row in report['findings']))
            self.assertEqual(Handler.requests, ['/', '/'])
            self.assertNotIn('do-not-export', str(report))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)

    def test_redirect_is_reported_but_never_followed(self):
        sock = MagicMock()
        sock.recv.return_value = b'HTTP/1.1 302 Found\r\nLocation: https://example.org/private?token=secret\r\n\r\n'
        with patch('audit.socket.create_connection', return_value=sock) as connect:
            response = http_probe('192.168.1.10', 80, hostname='router.home')
        self.assertEqual(connect.call_count, 1)
        self.assertEqual(connect.call_args.args[0], ('192.168.1.10', 80))
        self.assertEqual(response['redirect_scheme'], 'https')
        self.assertNotIn('secret', str(response))
        self.assertEqual(assess_http('192.168.1.10', 80, response), [])

    def test_truncated_headers_are_not_a_clean_result(self):
        sock = MagicMock()
        sock.recv.return_value = b'x' * 4096
        with patch('audit.socket.create_connection', return_value=sock):
            with self.assertRaises(ValueError):
                http_probe('192.168.1.10', 80)
        self.assertTrue(sock.close.called)

    def test_header_checks_only_for_html_and_hsts_for_dns_name(self):
        response = dict(status=200, headers={'content-type': 'application/json'})
        self.assertEqual(assess_http('192.168.1.10', 443, response, True, 'router.home'), [])
        response['headers'] = {'content-type':'text/html', 'x-content-type-options':'nosniff',
                               'content-security-policy':"default-src 'self'; frame-ancestors 'none'"}
        self.assertEqual(assess_http('192.168.1.10', 443, response, True), [])
        result = assess_http('192.168.1.10', 443, response, True, 'router.home')
        self.assertEqual(len(result), 1)
        self.assertIn('HSTS', result[0]['Regla'])

    def test_tls_validation_failure_has_evidence_not_exploit_claim(self):
        sock = MagicMock()
        with patch('audit.socket.create_connection', return_value=sock), patch('audit.tls_probe', side_effect=ssl.SSLCertVerificationError('hostname mismatch')), patch('audit.http_probe', return_value=dict(status=200, headers={})):
            report = run_audit('192.168.1.10', ports=(443,))
        self.assertEqual(len(report['findings']), 1)
        self.assertIn('no validado', report['findings'][0]['Regla'])
        self.assertIn('tls:443', report['completed_groups'])

    def test_reaudit_unreachable_does_not_mean_patched(self):
        old = finding('192.168.1.10',80,'Header','Baja','observado','corregir','http_html:80')
        old.update(Gestion='En progreso', Nota='Cambio en revisión')
        current = dict(findings=[], completed_groups=[])
        merged = reconcile(dict(findings=[old]), current)
        self.assertEqual(merged['findings'][0]['Verificacion'], 'Sin verificar en reauditoría')
        current['completed_groups'] = ['http_html:80']
        merged = reconcile(dict(findings=[old]), current)
        self.assertEqual(merged['findings'][0]['Verificacion'], 'No observado en reauditoría')
        self.assertEqual(merged['findings'][0]['Gestion'], 'En progreso')

    def test_reaudit_preserves_notes_and_cancellation(self):
        row = finding('192.168.1.10',80,'Header','Baja','observado','corregir','http_html:80')
        old = dict(row, Gestion='Mitigado por usuario', Nota='Actualizado')
        merged = reconcile(dict(findings=[old]),dict(findings=[row],completed_groups=['http_html:80']))
        self.assertEqual(merged['findings'][0]['Nota'],'Actualizado')
        self.assertEqual(merged['findings'][0]['Verificacion'],'Detectado')
        cancel = threading.Event()
        cancel.set()
        with patch('audit.socket.create_connection') as connect:
            report = run_audit('192.168.1.10', cancel=cancel)
        connect.assert_not_called()
        self.assertTrue(report['cancelled'])

    def test_engine_rejects_external_and_missing_hosts(self):
        engine = NetworkSecurity()
        engine._networks = [ipaddress.ip_network('192.168.1.0/24')]
        with patch.object(engine, 'refresh_context'):
            for ip in ('1.1.1.1','192.168.1.255','192.168.1.20'):
                with self.assertRaises(ValueError):
                    engine.start_audit(ip)
        self.assertFalse(engine.snapshot()['job']['running'])

    def test_engine_job_report_and_patch_tracking(self):
        engine = NetworkSecurity()
        engine._networks = [ipaddress.ip_network('192.168.1.0/24')]
        engine.observe_device('192.168.1.10')
        result = run_audit('192.168.1.10', ports=())
        result['findings'] = [finding('192.168.1.10',80,'HTTP','Media','HEAD /','HTTPS','http_transport:80')]
        with patch.object(engine,'refresh_context'), patch('security.run_audit',return_value=result):
            self.assertTrue(engine.start_audit('192.168.1.10'))
            engine._job.join(2)
        self.assertFalse(engine.snapshot()['job']['running'])
        self.assertTrue(engine.update_finding('192.168.1.10', result['findings'][0]['ID'],'En progreso','Probando actualización'))
        report = engine.snapshot()['audits'][0]
        self.assertEqual(report['findings'][0]['Nota'],'Probando actualización')
        report['findings'][0]['Nota'] = 'alterado'
        self.assertNotEqual(engine.snapshot()['audits'][0]['findings'][0]['Nota'],'alterado')
        self.assertTrue(engine.clear())
        self.assertEqual(engine.snapshot()['audits'],[])

    def test_audit_history_persists_in_sqlite(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / 'devices.sqlite3'
            engine1 = NetworkSecurity(registry_path=db_path)
            engine1._networks = [ipaddress.ip_network('192.168.1.0/24')]
            engine1.observe_device('192.168.1.10')
            result = run_audit('192.168.1.10', ports=())
            result['findings'] = [finding('192.168.1.10', 80, 'HTTP', 'Media', 'HEAD /', 'HTTPS', 'http_transport:80')]
            with patch.object(engine1, 'refresh_context'), patch('security.run_audit', return_value=result):
                self.assertTrue(engine1.start_audit('192.168.1.10'))
                engine1._job.join(2)
            self.assertTrue(engine1.update_finding('192.168.1.10', result['findings'][0]['ID'], 'Mitigado por usuario', 'HTTPS activado'))

            engine2 = NetworkSecurity(registry_path=db_path)
            audits = engine2.snapshot()['audits']
            self.assertEqual(len(audits), 1)
            self.assertEqual(audits[0]['ip'], '192.168.1.10')
            self.assertEqual(audits[0]['findings'][0]['Gestion'], 'Mitigado por usuario')
            self.assertEqual(audits[0]['findings'][0]['Nota'], 'HTTPS activado')


    def test_banner_fingerprint_maps_service_and_cpe(self):
        with patch('fingerprint.grab_banner', return_value=b'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n'):
            result = fingerprint.fingerprint_host('192.168.1.10', (22,))
        self.assertEqual(result['services'][0]['Producto'], 'openssh')
        self.assertEqual(result['services'][0]['Version'], '9.6')
        self.assertEqual(result['cpes'][0]['cpe'], 'cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*')
        self.assertEqual(fingerprint.identify_text('servicio sin marca')['Producto'], '')

    def test_http_stack_collects_server_and_powered_by_cpes(self):
        meta = dict(status=200, title='Panel', server='nginx/1.24.0', powered_by='PHP/8.2.12')
        with patch('fingerprint.http_metadata', return_value=meta):
            result = fingerprint.fingerprint_host('192.168.1.10', (80,))
        found = {item['cpe'] for item in result['cpes']}
        self.assertIn('cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*', found)
        self.assertIn('cpe:2.3:a:php:php:8.2.12:*:*:*:*:*:*:*', found)
        self.assertEqual(result['services'][0]['Producto'], 'nginx')

    def test_http_metadata_keeps_title_and_not_cookies(self):
        server = HTTPServer(('127.0.0.1', 0), TitleHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            meta = fingerprint.http_metadata('127.0.0.1', server.server_address[1])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(2)
        self.assertEqual(meta['title'], 'Panel de prueba')
        self.assertEqual(meta['server'], 'nginx/1.24.0')
        self.assertNotIn('do-not-export', str(meta))

    def test_certificate_parsing_from_real_der(self):
        parsed = fingerprint.parse_certificate(base64.b64decode(CERT_B64))
        self.assertEqual(parsed['subject_cn'], 'Network Sentinel Test')
        self.assertEqual(parsed['issuer_cn'], 'Network Sentinel Test')
        self.assertIn('network-sentinel.test', parsed['sans'])
        self.assertFalse(parsed['expired'])
        with self.assertRaises(ValueError):
            fingerprint.parse_certificate(b'not-a-certificate')

    def test_smb_negotiate_reports_dialect_and_signing(self):
        header = (b'\xfeSMB' + struct.pack('<HH', 64, 1) + struct.pack('<I', 0)
                  + struct.pack('<HH', 0, 1) + struct.pack('<I', 0) + struct.pack('<I', 0)
                  + struct.pack('<Q', 1) + struct.pack('<II', 0, 0) + struct.pack('<Q', 0) + b'\x00' * 16)
        message = header + struct.pack('<HHH', 65, 3, 0x0311) + b'\x00' * 30
        smb2 = b'\x00' + len(message).to_bytes(3, 'big') + message
        smb1_body = (b'\xffSMB' + b'\x72' + struct.pack('<I', 0) + b'\x00' * 27
                     + b'\x05' + struct.pack('<H', 5) + b'\x00' * 8)
        smb1 = b'\x00' + len(smb1_body).to_bytes(3, 'big') + smb1_body
        with patch('fingerprint._exchange', side_effect=[smb2, smb1]):
            result = fingerprint.smb_negotiate('192.168.1.10')
        self.assertEqual(result['dialect'], 'SMB 3.1.1')
        self.assertEqual(result['signing'], 'required')
        self.assertTrue(result['smb1'])

    def test_smb_findings_flag_smb1_and_missing_signing(self):
        fake = dict(smb1=True, smb2=True, dialect='SMB 3.1.1', signing='enabled', Detalle='SMB2')
        with patch('fingerprint.smb_negotiate', return_value=fake):
            result = fingerprint.fingerprint_host('192.168.1.10', (445,))
        rules = ' '.join(issue['Regla'] for issue in result['issues'])
        self.assertIn('SMBv1', rules)
        self.assertIn('firma', rules)
        self.assertIn('smb:445', result['completed'])

    def test_nvd_prioritizes_kev_then_exploit_then_score(self):
        payload = {'vulnerabilities': [
            {'cve': {'id': 'CVE-2024-0001', 'descriptions': [{'lang': 'en', 'value': 'media'}],
                     'metrics': {'cvssMetricV31': [{'cvssData': {'baseScore': 5.0}}]}, 'references': []}},
            {'cve': {'id': 'CVE-2024-0002', 'descriptions': [{'lang': 'en', 'value': 'kev'}],
                     'metrics': {'cvssMetricV31': [{'cvssData': {'baseScore': 7.5}}]},
                     'references': [], 'cisaExploitAdd': '2024-01-01'}},
            {'cve': {'id': 'CVE-2024-0003', 'descriptions': [{'lang': 'en', 'value': 'exploit'}],
                     'metrics': {'cvssMetricV31': [{'cvssData': {'baseScore': 6.1}}]},
                     'references': [{'url': 'https://www.exploit-db.com/exploits/12345'}]}},
        ]}
        client = cvefeed.NvdClient(fetcher=lambda cpe: payload, interval=0)
        result = cvefeed.cve_issues('192.168.1.10', [dict(
            cpe='cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*', Puerto=22,
            Producto='openssh', Version='9.6')], client)
        ids = [re.search(r'CVE-\d{4}-\d{4,}', row['Regla']).group(0) for row in result['issues']]
        self.assertEqual(ids, ['CVE-2024-0002', 'CVE-2024-0003', 'CVE-2024-0001'])
        self.assertEqual(result['issues'][0]['Prioridad'], 'Alta')
        self.assertIn('KEV', result['issues'][0]['Confianza'])
        self.assertEqual(result['issues'][1]['Prioridad'], 'Alta')
        self.assertIn('Exploit-DB', result['issues'][1]['Evidencia'])
        self.assertEqual(result['status'], 'ok')

    def test_nvd_failure_is_not_a_clean_result(self):
        def broken(cpe):
            raise OSError('NVD no disponible')
        client = cvefeed.NvdClient(fetcher=broken, interval=0)
        result = cvefeed.cve_issues('192.168.1.10', [dict(
            cpe='cpe:2.3:a:example:product:1:*:*:*:*:*:*:*', Puerto=80,
            Producto='product', Version='1')], client)
        self.assertEqual(result['status'], 'error')
        self.assertEqual(result['issues'], [])
        self.assertEqual(result['ports'], [])

    def test_nvd_offline_is_reported_as_disabled(self):
        import os
        with patch.dict(os.environ, {'NETSENTINEL_OFFLINE': '1'}):
            client = cvefeed.NvdClient(fetcher=lambda cpe: {}, interval=0)
            result = cvefeed.cve_issues('192.168.1.10', [dict(
                cpe='cpe:2.3:a:example:product:1:*:*:*:*:*:*:*', Puerto=80,
                Producto='product', Version='1')], client)
        self.assertEqual(result['status'], 'disabled')
        self.assertEqual(result['consulted'], 0)

    def test_run_audit_records_cve_ids_only_when_lookup_completes(self):
        cpes = [dict(cpe='cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*', Puerto=22,
                     Producto='openssh', Version='9.6', Evidencia='SSH')]
        fp = dict(services=[], cpes=cpes, issues=[], completed=[])
        cve = dict(id='CVE-2024-9999', score=9.8, kev=False, exploit=False,
                   summary='fallo remoto', reference='https://nvd.nist.gov/vuln/detail/CVE-2024-9999')
        ok = MagicMock()
        ok.lookup.return_value = dict(status='ok', cves=[cve])
        with patch('audit.socket.create_connection'), \
                patch('audit.fingerprint.fingerprint_host', return_value=fp), \
                patch('audit.NVD', ok):
            report = run_audit('192.168.1.10', ports=(22,))
        self.assertEqual(report['cve']['status'], 'ok')
        self.assertEqual(report['cve']['ports'], [22])
        self.assertEqual(report['cve']['ids'], ['CVE-2024-9999'])
        rows = [row for row in report['findings'] if 'CVE-2024-9999' in row['Regla']]
        self.assertEqual([row['Prioridad'] for row in rows], ['Crítica'])

        down = MagicMock()
        down.lookup.return_value = dict(status='error', cves=[])
        with patch('audit.socket.create_connection'), \
                patch('audit.fingerprint.fingerprint_host', return_value=fp), \
                patch('audit.NVD', down):
            report = run_audit('192.168.1.10', ports=(22,))
        self.assertEqual(report['cve']['status'], 'error')
        self.assertEqual(report['cve']['ports'], [])

    def test_reaudit_cve_absence_requires_successful_lookup(self):
        row = finding('192.168.1.10', 22, 'CVE candidato CVE-2024-9999 · openssh 9.6',
                      'Alta', 'evidencia', 'actualiza', 'cve:22')
        current = dict(findings=[], completed_groups=[],
                       cve=dict(status='ok', ports=[22], ids=['CVE-2024-9999']))
        merged = reconcile(dict(findings=[row]), current)
        self.assertEqual(merged['findings'][0]['Verificacion'], 'Detectado')
        current['cve']['ids'] = []
        merged = reconcile(dict(findings=[row]), current)
        self.assertEqual(merged['findings'][0]['Verificacion'], 'No observado en reauditoría')
        current['cve'] = dict(status='error', ports=[], ids=[])
        merged = reconcile(dict(findings=[row]), current)
        self.assertEqual(merged['findings'][0]['Verificacion'], 'Sin verificar en reauditoría')


if __name__ == '__main__':
    unittest.main()
