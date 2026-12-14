import time, socket, ipaddress
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit
import dns.message, dns.query, dns.rcode, dns.flags

PORTS = {'UDP':53,'TCP':53,'DoT':853,'DoH':443,'DoQ':853,'HTTP3':443}

def test(job):
    result = dict(job, timestamp=datetime.now(timezone.utc).isoformat())
    start = time.monotonic()
    try:
        host, proto, port = job['host'], job['protocol'], int(job['port'])
        timeout = float(job['timeout'])
        q = dns.message.make_query(job['domain'],job['qtype'])
        try: ip = str(ipaddress.ip_address(host))
        except ValueError: ip = socket.getaddrinfo(host,port)[0][4][0]
        result['resolved_ip'] = ip
        if proto == 'UDP': r = dns.query.udp(q,ip,port=port,timeout=timeout)
        elif proto == 'TCP': r = dns.query.tcp(q,ip,port=port,timeout=timeout)
        elif proto == 'DoT': r = dns.query.tls(q,ip,port=port,timeout=timeout,server_hostname=job['sni'] or host,verify=True)
        elif proto == 'DoQ': r = dns.query.quic(q,ip,port=port,timeout=timeout,server_hostname=job['sni'] or host,verify=True)
        elif proto in ('DoH','HTTP3'):
            u = urlsplit(job['doh'] or f'https://{job["sni"] or host}/dns-query')
            if u.scheme != 'https' or not u.hostname or u.username: raise ValueError('Valid HTTPS endpoint required')
            netloc = f'[{u.hostname}]' if ':' in u.hostname else u.hostname
            url = urlunsplit(('https',f'{netloc}:{port}',u.path or '/dns-query',u.query,''))
            kw = {'http_version':dns.query.HTTPVersion.H3} if proto == 'HTTP3' else {}
            r = dns.query.https(q,url,timeout=timeout,bootstrap_address=ip,verify=True,**kw)
        else: raise ValueError('Unknown protocol')
        if not q.is_response(r): raise ValueError('Response does not match query')
        result.update(status='DNS response',rcode=dns.rcode.to_text(r.rcode()),answers=[str(x) for x in r.answer],raw=r.to_text(),truncated=bool(r.flags & dns.flags.TC))
    except Exception as e:
        result.update(status=type(e).__name__,error=str(e),rcode='',answers=[],raw='')
    result['ms']=round((time.monotonic()-start)*1000,1)
    return result

def validate_providers(items):
    if not isinstance(items,list): raise ValueError('Provider catalog must be a list')
    seen=set()
    for p in items:
        if not isinstance(p,dict): raise ValueError('Provider must be an object')
        if any(not isinstance(p.get(k),str) or not p[k].strip() for k in ('name','primary')):
            raise ValueError('Provider name and primary target required')
        if any(not isinstance(p.get(k,''),str) for k in ('secondary','sni','doh')):
            raise ValueError('Provider fields must be strings')
        protocols=p.get('protocols',list(PORTS))
        if not isinstance(protocols,list) or not protocols or any(x not in PORTS for x in protocols):
            raise ValueError('Invalid provider protocols')
        if p['name'] in seen: raise ValueError('Duplicate provider name')
        seen.add(p['name'])

def csv_safe(value):
    if isinstance(value,str) and value.lstrip().startswith(('=','+','-','@')):
        return "'"+value
    if isinstance(value,str) and value.startswith(('\t','\r','\n')):
        return "'"+value
    return value
