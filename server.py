#!/usr/bin/env python3
"""XRECON Studio: dependency-free public-web reconnaissance."""
from __future__ import annotations
import argparse, csv, datetime as dt, html, io, ipaddress, json, os, re, socket, ssl, threading, time, secrets, sqlite3, uuid
import http.client
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parent
ACCESS_KEY = os.environ.get("XRECON_ACCESS_KEY", "")
DB_PATH = Path(os.environ.get("XRECON_DB_PATH", str(ROOT / "data" / "scans.sqlite3")))
SCAN_LOCK = threading.BoundedSemaphore(2)
MAX_SAVED_SCANS = 100
MAX_BYTES = 1_000_000
USER_AGENT = 'XReconWeb/2.0 (+authorized passive website intelligence)'

LOCK = threading.Lock()
LAST_SCAN = {}

def is_public_address(ip):
    obj = ipaddress.ip_address(ip)
    return obj.is_global

def clean_target(value):
    if not isinstance(value, str) or len(value) > 260:
        raise ValueError('Enter a valid public domain or URL (up to 260 characters).')
    value = value.strip()
    if not value: raise ValueError('Enter a domain or URL.')
    if '://' not in value: value = 'https://' + value
    parts = urlsplit(value)
    if parts.scheme not in ('http', 'https') or parts.username or parts.password or parts.port not in (None, 80, 443):
        raise ValueError('Only standard public HTTP/HTTPS web addresses are supported.')
    host = (parts.hostname or '').lower().rstrip('.')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError('IP address targets are not supported; use a public domain.')
    if not re.fullmatch(r'(?=.{4,253}$)[a-z0-9-]+(?:\.[a-z0-9-]+)+', host) or any(x.startswith('-') or x.endswith('-') for x in host.split('.')):
        raise ValueError('Enter a valid domain (for example, example.com).')
    return host, parts.scheme

def public_dns(host):
    results = sorted({item[4][0] for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})
    if not results or not all(is_public_address(ip) for ip in results):
        raise ValueError('Domain does not resolve exclusively to public IP addresses.')
    return results

class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.title = ''
        self.description = ''
        self.generator = ''
        self.in_title = False
    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if tag == 'title': self.in_title = True
        elif tag == 'a' and data.get('href'): self.links.append(data['href'])
        elif tag == 'meta':
            key = (data.get('name') or data.get('property') or '').lower()
            if key in ('description','og:description'): self.description = self.description or data.get('content','')
            if key == 'generator': self.generator = data.get('content', '')
    def handle_endtag(self, tag):
        if tag == 'title': self.in_title = False
    def handle_data(self, data):
        if self.in_title: self.title += data

class PinnedConnection(http.client.HTTPConnection):
    def __init__(self, host, ip, **kwargs):
        super().__init__(host, port=80, **kwargs)
        self.pinned_ip=ip
    def connect(self):
        self.sock=socket.create_connection((self.pinned_ip,80), self.timeout, self.source_address)

class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, ip, **kwargs):
        super().__init__(host, port=443, **kwargs)
        self.pinned_ip=ip
    def connect(self):
        raw=socket.create_connection((self.pinned_ip,443), self.timeout, self.source_address)
        try: self.sock=self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise

def fetch(host, scheme, path='/'):
    """No redirects, no non-standard ports, and pinned validated public IP."""
    ip=public_dns(host)[0]
    conn=None
    try:
        conn = PinnedHTTPSConnection(host, ip, timeout=6, context=ssl.create_default_context()) if scheme=='https' else PinnedConnection(host,ip,timeout=6)
        conn.request('GET', path, headers={'User-Agent': USER_AGENT, 'Accept': 'text/html,text/plain,application/xml;q=0.8,*/*;q=0.5', 'Connection': 'close'})
        res=conn.getresponse()
        body=res.read(MAX_BYTES+1)
        return {'status':res.status,'reason':res.reason,'headers':dict(res.getheaders()),'body':body[:MAX_BYTES].decode('utf-8',errors='replace'),'truncated':len(body)>MAX_BYTES}
    finally:
        if conn: conn.close()

def tls_info(host):
    public_dns(host)
    with socket.create_connection((public_dns(host)[0],443),timeout=6) as sock:
        with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as wrapped:
            cert = wrapped.getpeercert()
            def unpack(data): return ', '.join(f'{k}={v}' for group in data for k,v in group)
            return {'protocol': wrapped.version(), 'cipher': wrapped.cipher()[0], 'issuer': unpack(cert.get('issuer', ())), 'subject': unpack(cert.get('subject', ())), 'not_before': cert.get('notBefore'), 'expires': cert.get('notAfter'), 'san': [v for k,v in cert.get('subjectAltName',()) if k=='DNS'][:40]}

def scan(target, crawl=True):
    host, preferred = clean_target(target)
    ips = public_dns(host)
    started = time.monotonic()
    result = {'domain': host,'target':target,'timestamp':dt.datetime.now(dt.timezone.utc).isoformat(), 'ips': ips, 'modules':{},'pages':[],'links':[], 'findings':[], 'errors':[], 'duration_ms':0}
    def issue(level, title, desc, source): result['findings'].append({'level':level,'title':title,'description':desc,'source':source})
    try:
        result['modules']['tls'] = tls_info(host)
    except Exception as exc:
        result['errors'].append('TLS: '+str(exc))
    home = None
    scheme = preferred
    for candidate in dict.fromkeys([preferred, 'http' if preferred == 'https' else 'https']):
        try:
            home = fetch(host, candidate)
            scheme = candidate
            break
        except Exception as exc: result['errors'].append(f'{candidate.upper()}: {exc}')
    if home:
        result['modules']['http'] = {'scheme':scheme,'status':home['status'],'headers':home['headers'],'truncated':home['truncated']}
        headers = {k.lower():v for k,v in home['headers'].items()}
        result['modules']['technology'] = {'server':headers.get('server','Unknown'), 'powered_by': headers.get('x-powered-by','Not disclosed')}
        result['modules']['security_headers'] = {h:headers.get(h) for h in ['strict-transport-security','content-security-policy','x-content-type-options','referrer-policy','permissions-policy','x-frame-options']}
        if home['status'] in range(300,400):
            issue('info','Redirect detected','The homepage redirects; redirects are deliberately not followed.', 'HTTP')
        if not headers.get('content-security-policy'): issue('low','CSP not observed','Content-Security-Policy was not present on this response. This alone does not establish a vulnerability.','HTTP headers')
        if scheme == 'https' and not headers.get('strict-transport-security'): issue('low','HSTS not observed','Strict-Transport-Security was not present on this response.','HTTP headers')
        parser = LinkParser()
        try: parser.feed(home['body'])
        except Exception as exc: result['errors'].append('HTML parsing: '+str(exc))
        result['modules']['metadata'] = {'title': parser.title.strip()[:250], 'description':parser.description[:500], 'generator':parser.generator[:100]}
        seen = set()
        for href in parser.links:
            absolute = urljoin(f'{scheme}://{host}/',href)
            split = urlsplit(absolute)
            if split.scheme not in ('http','https') or not split.hostname: continue
            normalized = urlunsplit((split.scheme,split.netloc,split.path or '/',split.query,''))
            if normalized not in seen:
                seen.add(normalized)
                result['links'].append({'url':normalized,'internal':split.hostname.lower().rstrip('.')==host})
            if len(result['links']) >= 250: break
        if crawl and home['status'] == 200:
            paths = []
            for l in result['links']:
                p = urlsplit(l['url'])
                if l['internal'] and p.path not in ('','/') and p.path not in paths and not p.query: paths.append(p.path)
                if len(paths)>=4: break
            for path in paths:
                try:
                    response = fetch(host,scheme,path)
                    result['pages'].append({'path':path, 'status':response['status'],'bytes':len(response['body'].encode('utf-8'))})
                except Exception as exc: result['pages'].append({'path':path,'error':str(exc)})
    for path, name in [('/robots.txt','robots'),('/sitemap.xml','sitemap'),('/.well-known/security.txt','security_txt')]:
        try:
            response = fetch(host,scheme,path)
            content = response['body'][:12000] if response['status'] == 200 else ''
            result['modules'][name] = {'status':response['status'],'content': content}
        except Exception as exc: result['modules'][name] = {'error':str(exc)}
    if 'tls' in result['modules']:
        try:
            exp = dt.datetime.strptime(result['modules']['tls']['expires'],'%b %d %H:%M:%S %Y %Z').replace(tzinfo=dt.timezone.utc)
            remaining=(exp-dt.datetime.now(dt.timezone.utc)).days
            if remaining<30: issue('medium','Certificate expiry approaching', f'TLS certificate expires in approximately {remaining} days.','TLS')
        except Exception: pass
    result['duration_ms']=round((time.monotonic()-started)*1000)
    result['summary']={'ips':len(ips),'links':len(result['links']),'pages':len(result['pages']),'findings':len(result['findings'])}
    return result

def init_db():
    DB_PATH.parent.mkdir(parents=True,exist_ok=True)
    with sqlite3.connect(DB_PATH,timeout=10) as db:
        db.execute('CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, domain TEXT NOT NULL, report TEXT NOT NULL)')
        db.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON scans(timestamp DESC)')

def save_scan(result):
    report_id=uuid.uuid4().hex[:16]
    result['id']=report_id
    with sqlite3.connect(DB_PATH,timeout=10) as db:
        db.execute('INSERT INTO scans VALUES (?,?,?,?)',(report_id,result['timestamp'],result['domain'],json.dumps(result)))
        db.execute('DELETE FROM scans WHERE id NOT IN (SELECT id FROM scans ORDER BY timestamp DESC LIMIT ?)',(MAX_SAVED_SCANS,))
    return result

def scan_history():
    with sqlite3.connect(DB_PATH,timeout=10) as db:
        return [{'id':row[0],'timestamp':row[1],'domain':row[2]} for row in db.execute('SELECT id,timestamp,domain FROM scans ORDER BY timestamp DESC LIMIT 100')]

def load_report(report_id):
    if not re.fullmatch('[0-9a-f]{16}',report_id): return None
    with sqlite3.connect(DB_PATH,timeout=10) as db:
        row=db.execute('SELECT report FROM scans WHERE id=?',(report_id,)).fetchone()
    return json.loads(row[0]) if row else None

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): print('%s - %s' % (self.address_string(), fmt % args))
    def respond(self, status, payload):
        data=json.dumps(payload,ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('X-Frame-Options','DENY')
        self.end_headers()
        self.wfile.write(data)
    def authorized(self):
        if not ACCESS_KEY: return self.client_address[0] in ('127.0.0.1','::1')
        supplied=self.headers.get('X-Access-Key','')
        return bool(supplied) and secrets.compare_digest(supplied,ACCESS_KEY)
    def do_GET(self):
        path=urlsplit(self.path).path
        if path=='/api/health': return self.respond(200,{'ok':True,'app':'XRECON Web','version':'2.0'})
        if path=='/api/auth': return self.respond(200 if self.authorized() else 401,{'authorized':self.authorized()})
        if path=='/api/history':
            if not self.authorized(): return self.respond(401,{'error':'Access key required.'})
            return self.respond(200,{'items':scan_history()})
        if path.startswith('/api/reports/'):
            if not self.authorized(): return self.respond(401,{'error':'Access key required.'})
            report=load_report(path.split('/')[-1])
            return self.respond(200,report) if report else self.respond(404,{'error':'Report not found.'})
        files={'/':'index.html','/app.js':'app.js','/style.css':'style.css'}
        if path not in files: return self.send_error(404)
        content=(ROOT/'static'/files[path]).read_bytes()
        self.send_response(200)
        self.send_header('Content-Type', {'/':'text/html; charset=utf-8','/app.js':'text/javascript; charset=utf-8','/style.css':'text/css; charset=utf-8'}[path])
        self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'")
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Length',str(len(content)))
        self.end_headers()
        self.wfile.write(content)
    def do_POST(self):
        if self.path!='/api/scan': return self.send_error(404)
        if not self.authorized(): return self.respond(401,{'error':'Access key missing or incorrect.'})
        try: length=int(self.headers.get('Content-Length','0'))
        except ValueError: return self.respond(400,{'error':'Invalid content length.'})
        if length<1 or length>2048: return self.respond(400,{'error':'Invalid request size.'})
        if not SCAN_LOCK.acquire(blocking=False): return self.respond(429,{'error':'Scanner busy, retry shortly.'})
        try:
            body=json.loads(self.rfile.read(length))
            if not isinstance(body,dict): raise ValueError('Expected JSON object.')
            target=body.get('target','')
            host,_=clean_target(target)
            now=time.monotonic()
            with LOCK:
                if now-LAST_SCAN.get(host,-999)<15: return self.respond(429,{'error':'Please wait 15 seconds before rescanning this domain.'})
                LAST_SCAN[host]=now
            data=save_scan(scan(target, bool(body.get('crawl',True))))
            return self.respond(200,data)
        except (ValueError,socket.gaierror,json.JSONDecodeError) as exc: return self.respond(400,{'error':str(exc)})
        except Exception as exc: return self.respond(502,{'error':f'Scan could not complete: {exc}'})
        finally: SCAN_LOCK.release()

def main():
    parser=argparse.ArgumentParser(description='XRECON Studio Web 2.0')
    parser.add_argument('--port',type=int,default=int(os.environ.get('PORT','8765')))
    parser.add_argument('--host',default=os.environ.get('HOST','127.0.0.1'))
    args=parser.parse_args()
    if args.host not in ('127.0.0.1','localhost','::1') and not ACCESS_KEY:
        raise SystemExit('Refusing public bind: set XRECON_ACCESS_KEY environment variable first.')
    init_db()
    server=ThreadingHTTPServer((args.host,args.port),Handler)
    print(f'XRECON Web 2.0 running at http://{args.host}:{args.port}', flush=True)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()

if __name__=='__main__': main()
