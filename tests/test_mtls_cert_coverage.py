"""The served mTLS certificate must name the host clients dial.

Live defect 2026-10-16: the beacon pinned ``data/certs/mtls_server.crt`` (pin
matched), connected to ``https://127.0.0.1:9443``, and NO HTTP request ever
reached the listener. The certificate had been generated for host
``0.0.0.0`` (CN 0.0.0.0, SAN: ``DNS:localhost`` only) and
``ensure_mtls_material`` reused it forever, so schannel (WinHTTP) verified the
SAN against the URL host and aborted the handshake client-side — the listener
only saw a connection that died mid-TLS. These tests pin the reuse rule:
reuse only when the existing certificate still covers the requested host,
regenerate from the SAME CA when it does not, and never rotate on bind-all.
"""
import hashlib
import os
import tempfile
import unittest

from phantom.utils.beacon_auth import (ensure_mtls_material,
                                       server_cert_covers_host)


def _sha(path: str) -> str:
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


class TestServerCertCoverage(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="phantom_mtls_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def test_cert_generated_for_a_host_covers_it(self):
        paths = ensure_mtls_material(self.tmp, "127.0.0.1")
        self.assertTrue(server_cert_covers_host(paths["server_cert"], "127.0.0.1"))
        # the historical contract: localhost is always a SAN
        self.assertTrue(server_cert_covers_host(paths["server_cert"], "localhost"))

    def test_reuse_is_safe_when_covered(self):
        paths = ensure_mtls_material(self.tmp, "127.0.0.1")
        before = _sha(paths["server_cert"])
        paths2 = ensure_mtls_material(self.tmp, "127.0.0.1")
        self.assertEqual(before, _sha(paths2["server_cert"]),
                         "a covered certificate must NOT rotate (every "
                         "deployed beacon pins it and would die)")

    def test_host_change_regenerates_but_keeps_the_ca(self):
        paths = ensure_mtls_material(self.tmp, "127.0.0.1")
        ca_before, cert_before = _sha(paths["ca_cert"]), _sha(paths["server_cert"])
        paths2 = ensure_mtls_material(self.tmp, "192.168.1.50")
        self.assertNotEqual(cert_before, _sha(paths2["server_cert"]))
        self.assertEqual(ca_before, _sha(paths2["ca_cert"]),
                         "the CA must survive: issued client certificates "
                         "stay valid across a server-certificate rotation")
        self.assertTrue(server_cert_covers_host(paths2["server_cert"],
                                                "192.168.1.50"))
        self.assertTrue(server_cert_covers_host(paths2["server_cert"],
                                                "localhost"))

    def test_the_live_defect_shape_regenerates(self):
        """host=0.0.0.0 (bind all) then a 127.0.0.1 dial: the reopened cert
        must cover the loopback address the beacon actually dials."""
        stale = ensure_mtls_material(self.tmp, "0.0.0.0")
        self.assertTrue(server_cert_covers_host(stale["server_cert"],
                                                "localhost"))
        self.assertFalse(server_cert_covers_host(stale["server_cert"],
                                                 "127.0.0.1"))
        fixed = ensure_mtls_material(self.tmp, "127.0.0.1")
        self.assertTrue(server_cert_covers_host(fixed["server_cert"],
                                                "127.0.0.1"))

    def test_bind_all_reuse_never_rotates(self):
        paths = ensure_mtls_material(self.tmp, "0.0.0.0")
        before = _sha(paths["server_cert"])
        ensure_mtls_material(self.tmp, "0.0.0.0")
        self.assertEqual(before, _sha(paths["server_cert"]),
                         "0.0.0.0 says nothing about the dial name: it must "
                         "not rotate the material")

    def test_dns_host_name(self):
        paths = ensure_mtls_material(self.tmp, "c2.lab.local")
        self.assertTrue(server_cert_covers_host(paths["server_cert"],
                                                "c2.lab.local"))
        self.assertFalse(server_cert_covers_host(paths["server_cert"],
                                                 "other.lab.local"))

    def test_unreadable_or_absent_cert_is_not_covered(self):
        self.assertFalse(server_cert_covers_host(
            os.path.join(self.tmp, "missing.crt"), "localhost"))

    def test_certificates_carry_key_identifiers(self):
        from cryptography import x509
        from phantom.utils.beacon_auth import issue_client_certificate

        paths = ensure_mtls_material(self.tmp, "127.0.0.1")
        with open(paths["ca_cert"], "rb") as handle:
            ca_cert = x509.load_pem_x509_certificate(handle.read())
        ca_ski = ca_cert.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier).value.digest
        ca_usage = ca_cert.extensions.get_extension_for_class(x509.KeyUsage).value
        self.assertTrue(ca_usage.key_cert_sign)
        with open(paths["server_cert"], "rb") as handle:
            server_cert = x509.load_pem_x509_certificate(handle.read())
        server_aki = server_cert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier).value
        self.assertEqual(server_aki.key_identifier, ca_ski)
        server_ski = server_cert.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier).value
        self.assertEqual(server_ski.digest, x509.SubjectKeyIdentifier.from_public_key(
            server_cert.public_key()).digest)
        material = issue_client_certificate("B-IDS", self.tmp)
        client_cert = x509.load_pem_x509_certificate(
            material["client_cert_pem"].encode("ascii"))
        client_aki = client_cert.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier).value
        self.assertEqual(client_aki.key_identifier, ca_ski)
        client_ski = client_cert.extensions.get_extension_for_class(
            x509.SubjectKeyIdentifier).value
        self.assertIsNotNone(client_ski)

    def test_server_cert_without_aki_is_regenerated(self):
        from datetime import datetime, timedelta, timezone
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        directory = self.tmp
        os.makedirs(directory, exist_ok=True)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "old")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder()
                .subject_name(name).issuer_name(name)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(days=1))
                .sign(key, hashes.SHA256()))
        with open(os.path.join(directory, "server_cert"), "wb") as handle:
            handle.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(os.path.join(directory, "server_key"), "wb") as handle:
            handle.write(key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ))
        paths = ensure_mtls_material(directory)
        with open(paths["server_cert"], "rb") as handle:
            cert2 = x509.load_pem_x509_certificate(handle.read())
        self.assertIsNotNone(cert2.extensions.get_extension_for_class(
            x509.AuthorityKeyIdentifier))


if __name__ == "__main__":
    unittest.main()
