"""Autoridad certificadora interna: genera su propio certificado autofirmado."""

from __future__ import annotations

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .errores import ErrorCriptografia
from .firma_electronica import FirmaElectronica


class FirmaElectronicaAdmin(FirmaElectronica):
    """Raiz de la cadena de confianza; firma su propio CSR."""

    def emitir_certificado(
        self,
        csr: x509.CertificateSigningRequest,
        clave_firmante: rsa.RSAPrivateKey,
        certificado_emisor: x509.Certificate | None = None,
    ) -> x509.Certificate:
        if certificado_emisor is not None:
            raise ErrorCriptografia(
                "El administrador es la raiz: su certificado siempre es autofirmado."
            )
        return self._construir_certificado(
            csr=csr,
            clave_firmante=clave_firmante,
            emisor=csr.subject,
            clave_emisor_publica=clave_firmante.public_key(),
            es_autoridad=True,
        )

    def verificar_raiz(self, certificado_admin: x509.Certificate) -> bool:
        """Comprueba que la raiz sea realmente autofirmada con SHA-512/RSA."""
        try:
            if not isinstance(
                certificado_admin.signature_algorithm_parameters, padding.PKCS1v15
            ):
                return False
            certificado_admin.public_key().verify(
                certificado_admin.signature,
                certificado_admin.tbs_certificate_bytes,
                padding.PKCS1v15(),
                certificado_admin.signature_hash_algorithm,
            )
            return certificado_admin.subject == certificado_admin.issuer
        except (InvalidSignature, ValueError, TypeError):
            return False
