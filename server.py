#!/usr/bin/env python3
"""VulnScan backend (Python 3.9+, standard library only).
Run:  ALLOWED_TARGETS="localhost,127.0.0.1" python3 server.py
Open: http://127.0.0.1:8000
Scan only systems you own or have written permission to test."""
import ftplib, http.client, json, os, re, socket, ssl, threading, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PORT = int(os.environ.get('PORT', 8000))
ALLOWED = {t.strip().lower() for t in os.environ.get('ALLOWED_TARGETS', 'localhost,127.0.0.1').split(',') if t.strip()}
TIMEOUT = 1.5
SLOTS = threading.Semaphore(2)
ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
NAMES = {21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',53:'DNS',80:'HTTP',110:'POP3',143:'IMAP',443:'HTTPS',445:'SMB',
         3306:'MySQL',3389:'RDP',5432:'PostgreSQL',5900:'VNC',6379:'Redis',8080:'HTTP-Alt',9200:'Elasticsearch',27017:'MongoDB'}
RISKY = {21,23,111,135,139,445,2049,3389,5900,6379,9200,27017}
PLAINTEXT = {21:'Use SFTP or FTPS.', 23:'Use SSH.', 110:'Use POP3S (995).', 143:'Use IMAPS (993).'}
HEADERS = [('Strict-Transport-Security','HIGH'), ('Content-Security-Policy','HIGH'), ('X-Frame-Options','MEDIUM'),
           ('X-Content-Type-Options','MEDIUM'), ('Referrer-Policy','LOW'), ('Permissions-Policy','LOW')]

def connect(ip, port, wait=TIMEOUT):
    return socket.create_connection((ip, port), wait)

def is_open(ip, port):
    try:
        with connect(ip, port): return True
    except OSError: return False

def banner(ip, port):
    try:
        with connect(ip, port, 4) as s: return s.recv(200).decode(errors='replace').strip()
    except OSError: return ''

def anonymous_ftp(ip):
    try:
        with ftplib.FTP() as ftp:
            ftp.connect(ip, 21, 5); ftp.login()
            return True
    except ftplib.all_errors: return False

def unverified(version=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    if version:
        ctx.set_ciphers('ALL:@SECLEVEL=0')
        ctx.minimum_version = ctx.maximum_version = version
    return ctx

def tls_connect(ip, host, ctx):
    with connect(ip, 443, 5) as raw, ctx.wrap_socket(raw, server_hostname=host) as s:
        return s.getpeercert()

def fetch(ip, host, port):   # one GET /, redirects are not followed
    conn = http.client.HTTPConnection(host, port, timeout=5)
    conn.sock = connect(ip, port, 5)
    try:
        if port == 443: conn.sock = unverified().wrap_socket(conn.sock, server_hostname=host)
        conn.request('GET', '/', headers={'Host': f'[{host}]' if ':' in host else host, 'User-Agent': 'VulnScan'})
        r = conn.getresponse()
        return r.status, r.headers
    finally: conn.close()

def scan(target, start, end, modules, emit):
    started = time.time()
    report = dict(target=target, ip='', scan_time=datetime.now(timezone.utc).isoformat(),
                  ports_scanned='ports' in modules, skipped=[], open_ports=[], findings=[])
    def log(msg, level=''): emit({'log': msg, 'level': level})
    def step(pct, label): emit({'pct': pct, 'label': label})
    def add(sev, category, title, detail, fix):
        report['findings'].append(dict(severity=sev, category=category, title=title, detail=detail, recommendation=fix))
        log(f'  {sev}: {title}', 'err' if sev == 'CRITICAL' else 'warn' if sev in ('HIGH', 'MEDIUM') else 'ok')
    def skip(module, reason):
        report['skipped'].append(dict(module=module, reason=reason))
        log(f'  Skipped {module}: {reason}', 'warn')

    step(2, 'Resolving hostname…')
    infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    ip = report['ip'] = sorted(infos, key=lambda i: i[0] != socket.AF_INET)[0][4][0]
    log(f'Resolved {target} → {ip}', 'ok')
    found = report['open_ports']
    if 'ports' in modules:
        pool = ThreadPoolExecutor(200)
        try:
            jobs = {pool.submit(is_open, ip, p): p for p in range(start, end + 1)}
            for n, job in enumerate(as_completed(jobs), 1):
                if job.result(): found.append(jobs[job])
                if n % 50 == 0 or n == len(jobs): step(5 + n * 55 // len(jobs), f'Scanning ports… {n}/{len(jobs)}')
        finally: pool.shutdown(wait=False, cancel_futures=True)
        found.sort()
        for p in found:
            add('HIGH' if p in RISKY else 'INFO', 'Open Port', f'Port {p}/{NAMES.get(p, "Unknown")} is open',
                f'A TCP connection to {ip}:{p} succeeded from the scanner.', 'Close or firewall it if it is not required.')
    else:
        for key, name in (('weak', 'Weak Protocols'), ('headers', 'HTTP Security Headers'),
                          ('versions', 'Software Versions'), ('ssl', 'SSL/TLS Certificate')):
            if key in modules: skip(name, 'needs Port Scanning')
        modules = set()

    if 'weak' in modules:
        step(62, 'Checking weak protocols…')
        for p in sorted(PLAINTEXT.keys() & set(found)):
            add('HIGH', 'Weak Protocol', f'{NAMES[p]} is open', f'Port {p} may accept logins without encryption.', PLAINTEXT[p])
        if 21 in found and anonymous_ftp(ip):
            add('CRITICAL', 'Weak Configuration', 'Anonymous FTP login accepted', 'Login worked without credentials.', 'Disable anonymous FTP.')

    if 'headers' in modules:
        step(70, 'Analysing HTTP headers…')
        web = [p for p in (443, 80) if p in found]
        if not web: skip('HTTP Security Headers', 'port 80/443 not open in range')
        else:
            try:
                _, headers = fetch(ip, target, web[0])
                for name, sev in HEADERS:
                    if not headers.get(name) and (web[0] == 443 or name != 'Strict-Transport-Security'):
                        add(sev, 'Missing Header', f'Missing Security Header: {name}', f'The response for / on port {web[0]} lacks it.', f'Add the {name} header.')
                server = headers.get('Server', '')
                if re.search(r'\d', server):
                    add('LOW', 'Information Disclosure', f'Server version disclosed: {server}', 'The Server header reveals a version.', 'Hide the version.')
                if 80 in found:
                    status, h80 = fetch(ip, target, 80)
                    if not (300 <= status < 400 and h80.get('Location', '').startswith('https://')):
                        add('MEDIUM', 'TLS Configuration', 'HTTP does not redirect to HTTPS', 'Port 80 serves without an HTTPS redirect.', 'Redirect to HTTPS.')
            except (OSError, http.client.HTTPException) as e: skip('HTTP Security Headers', f'request failed: {e}')

    if 'versions' in modules:
        step(80, 'Grabbing service banners…')
        for p in [p for p in found if p in (21, 22, 25, 110, 143, 3306)]:
            text = banner(ip, p)
            if not text: continue
            log(f'  Banner {p}: {text[:80]}', 'info')
            if 'vsFTPd 2.3.4' in text:
                add('CRITICAL', 'Outdated Software', 'vsftpd 2.3.4 banner (CVE-2011-2523)', 'This release was distributed with a backdoor.', 'Replace it now.')
            elif p == 22 and text.startswith('SSH-1.') and not text.startswith('SSH-1.99'):
                add('HIGH', 'Outdated Software', 'SSH protocol 1 offered', text[:80], 'Allow only SSH 2.')
            elif p == 3306 and 'MariaDB' not in text and re.search(r'(?<![\d.])(5\.\d+|8\.0)\.\d+', text):
                add('HIGH', 'Outdated Software', 'End-of-life MySQL release', 'The handshake reports MySQL 5.x or 8.0.', 'Upgrade to a supported release.')
            elif p != 22 and re.search(r'\d+\.\d+', text):
                add('LOW', 'Information Disclosure', f'Version shown in banner on port {p}', text[:80], 'Hide the version.')

    if 'ssl' in modules:
        step(90, 'Checking SSL/TLS…')
        if 443 not in found: skip('SSL/TLS Certificate', 'port 443 not open in range')
        else:
            for version, name in ((ssl.TLSVersion.TLSv1, 'TLS 1.0'), (ssl.TLSVersion.TLSv1_1, 'TLS 1.1')):
                try:
                    tls_connect(ip, target, unverified(version))
                    add('HIGH', 'TLS Configuration', f'Deprecated {name} accepted', f'The server completed a {name} handshake.', 'Require TLS 1.2 or newer.')
                except (OSError, ValueError): log(f'  {name}: handshake failed', 'info')
            try:
                cert = tls_connect(ip, target, ssl.create_default_context())
                days = int((ssl.cert_time_to_seconds(cert['notAfter']) - time.time()) // 86400)
                if days < 30: add('MEDIUM', 'TLS Configuration', f'Certificate expires in {days} days', cert['notAfter'], 'Renew it.')
            except ssl.SSLCertVerificationError as e:
                add('HIGH', 'TLS Configuration', 'Certificate is not trusted', e.verify_message, 'Install a valid certificate.')
            except OSError as e: skip('SSL/TLS Certificate', str(e))

    report['findings'].sort(key=lambda f: ORDER.index(f['severity']))
    report['summary'] = {s: sum(f['severity'] == s for f in report['findings']) for s in ORDER}
    report['duration_seconds'] = round(time.time() - started, 1)
    log(f'Scan complete: {len(report["findings"])} finding(s)', 'ok')
    step(100, 'Done')
    emit({'report': report})

class Handler(BaseHTTPRequestHandler):
    """CORS-enabled API for the separately hosted GitHub Pages frontend."""

    def allowed_origins(self):
        raw = os.environ.get('FRONTEND_ORIGINS', 'https://ravana0.github.io')
        return {item.strip().rstrip('/') for item in raw.split(',') if item.strip()}

    def origin_allowed(self):
        origin = (self.headers.get('Origin') or '').rstrip('/')
        return bool(origin) and origin in self.allowed_origins()

    def add_cors_headers(self):
        origin = (self.headers.get('Origin') or '').rstrip('/')
        if origin and origin in self.allowed_origins():
            self.send_header('Access-Control-Allow-Origin', origin)
            self.send_header('Vary', 'Origin')
            self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
            self.send_header('Access-Control-Allow-Headers', 'Content-Type')
            self.send_header('Access-Control-Max-Age', '600')

    def reply(self, code, body, kind='application/json'):
        self.send_response(code)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Cache-Control', 'no-store')
        self.add_cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def fail(self, code, message):
        self.reply(code, json.dumps({'error': message}).encode())

    def do_OPTIONS(self):
        if self.path != '/api/scan':
            return self.fail(404, 'Not found')
        if not self.origin_allowed():
            return self.fail(403, 'Origin is not allowed')
        self.send_response(204)
        self.add_cors_headers()
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_GET(self):
        if self.path in ('/', '/health'):
            return self.reply(200, json.dumps({'ok': True, 'service': 'VulnScan API'}).encode())
        return self.fail(404, 'Not found')

    def do_POST(self):
        if self.path != '/api/scan':
            return self.fail(404, 'Not found')
        if not self.origin_allowed():
            return self.fail(403, 'Origin is not allowed')
        content_type = (self.headers.get('Content-Type') or '').split(';', 1)[0].strip().lower()
        if content_type != 'application/json':
            return self.fail(415, 'Content-Type must be application/json')
        try:
            size = int(self.headers.get('Content-Length', 0))
            if not 0 < size <= 4096:
                raise ValueError
            req = json.loads(self.rfile.read(size))
            target = str(req['target']).strip().lower().rstrip('.')
            start, end = int(req['start']), int(req['end'])
            modules = set(req['modules'])
            valid_modules = {'ports', 'weak', 'headers', 'versions', 'ssl'}
            if (not target or not 1 <= start <= end <= 65535 or end - start > 4095
                    or not modules or not modules <= valid_modules):
                raise ValueError
        except (ValueError, KeyError, TypeError, json.JSONDecodeError):
            return self.fail(400, 'Invalid scan request')

        # Exact allowlist only. Never use '*' or allow arbitrary public targets.
        if target not in ALLOWED:
            return self.fail(403, f'{target} is not in ALLOWED_TARGETS. Add only a system you own or are authorised to test.')
        if not SLOTS.acquire(blocking=False):
            return self.fail(429, 'Two scans are already running.')

        def emit(event):
            self.wfile.write((json.dumps(event) + '\n').encode())
            self.wfile.flush()

        try:
            self.send_response(200)
            self.send_header('Content-Type', 'application/x-ndjson; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.add_cors_headers()
            self.end_headers()
            try:
                scan(target, start, end, modules, emit)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception as exc:
                emit({'error': f'Scan failed: {exc}'})
        finally:
            SLOTS.release()

    def log_message(self, fmt, *args):
        super().log_message(fmt, *args)

if __name__ == '__main__':
    print(f'VulnScan API listening on port {PORT}; allowed targets: {", ".join(sorted(ALLOWED))}')
    ThreadingHTTPServer(('0.0.0.0', PORT), Handler).serve_forever()
