"""Offline regression tests; no real DNS requests are sent."""
import unittest
from unittest.mock import patch
import dns.message
import dns.rcode
import dns.flags
import engine

class EngineTests(unittest.TestCase):
    def job(self, protocol='UDP', **overrides):
        return dict(provider='Test', host='192.0.2.1', protocol=protocol,
                    port=engine.PORTS[protocol], timeout=1, domain='example.com',
                    qtype='A', sni='dns.example.com',
                    doh='https://dns.example.com/dns-query', **{}) | overrides

    def test_udp_success(self):
        with patch('engine.dns.query.udp', side_effect=lambda q,*a,**k: dns.message.make_response(q)) as send:
            r=engine.test(self.job())
        self.assertEqual(r['status'], 'DNS response')
        self.assertEqual(r['rcode'], 'NOERROR')
        self.assertEqual(send.call_args.kwargs['port'],53)

    def test_dns_error_is_response(self):
        def reply(q,*a,**k):
            r=dns.message.make_response(q)
            r.set_rcode(dns.rcode.NXDOMAIN)
            return r
        with patch('engine.dns.query.tcp',side_effect=reply):
            r=engine.test(self.job('TCP'))
        self.assertEqual((r['status'],r['rcode']),('DNS response','NXDOMAIN'))

    def test_timeout_not_success(self):
        with patch('engine.dns.query.udp',side_effect=TimeoutError('timeout')):
            r=engine.test(self.job())
        self.assertEqual(r['status'],'TimeoutError')
        self.assertEqual(r['answers'],[])

    def test_encrypted_certificate_verification(self):
        for proto,method in [('DoT','tls'),('DoQ','quic'),('DoH','https'),('HTTP3','https')]:
            with self.subTest(proto=proto), patch('engine.dns.query.'+method,side_effect=lambda q,*a,**k: dns.message.make_response(q)) as send:
                r=engine.test(self.job(proto))
                self.assertEqual(r['status'],'DNS response')
                self.assertIs(send.call_args.kwargs['verify'],True)

    def test_invalid_https(self):
        with patch('engine.dns.query.https') as send:
            r=engine.test(self.job('DoH',doh='http://dns.example.com/dns-query'))
        self.assertEqual(r['status'],'ValueError')
        send.assert_not_called()

    def test_mismatched_response(self):
        with patch('engine.dns.query.udp',return_value=dns.message.make_response(dns.message.make_query('other.example','A'))):
            self.assertEqual(engine.test(self.job())['status'],'ValueError')

    def test_validate_catalog(self):
        engine.validate_providers([dict(name='Test',primary='192.0.2.1',protocols=['UDP'])])
        for bad in ({},[{}],[dict(name='x',primary='a',protocols='UDP')],[dict(name='x',primary='a'),dict(name='x',primary='b')]):
            with self.assertRaises(ValueError): engine.validate_providers(bad)

    def test_csv_safe(self):
        self.assertEqual(engine.csv_safe('=1+1'),"'=1+1")
        self.assertEqual(engine.csv_safe('  @SUM(A1)'),"'  @SUM(A1)")
        self.assertEqual(engine.csv_safe(53),53)

if __name__=='__main__':
    unittest.main()
