"""Autoridad certificadora interna: genera su propio certificado autofirmado."""

from __future__ import annotations

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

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
