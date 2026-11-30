"""Titular usuario: su certificado es emitido por la autoridad (administrador)."""

from __future__ import annotations

from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .errores import ErrorCriptografia
from .firma_electronica import FirmaElectronica


class FirmaElectronicaUser(FirmaElectronica):
    """Hija de FirmaElectronica; no puede emitir su propio certificado."""

    def emitir_certificado(
        self,
        csr: x509.CertificateSigningRequest,
        clave_firmante: rsa.RSAPrivateKey,
        certificado_emisor: x509.Certificate | None = None,
    ) -> x509.Certificate:
        if certificado_emisor is None:
            raise ErrorCriptografia(
                "No se puede emitir un certificado de usuario sin el certificado "
                "del administrador que lo respalde."
            )
        return self._construir_certificado(
            csr=csr,
            clave_firmante=clave_firmante,
            emisor=certificado_emisor.subject,
            clave_emisor_publica=certificado_emisor.public_key(),
            es_autoridad=False,
        )

    def verificar_cadena(
        self,
        certificado_usuario: x509.Certificate,
        certificado_admin: x509.Certificate,
    ) -> dict[str, bool]:
        """Verifica raiz, emision y vigencia de forma independiente."""
        ahora = datetime.now(timezone.utc)

        raiz_valida = self._firma_autofirmada(certificado_admin)
        emision_valida = self._firma_del_emisor(
            certificado_usuario, certificado_admin
        ) and certificado_usuario.issuer == certificado_admin.subject

        vigente = self._esta_vigente(certificado_admin, ahora) and self._esta_vigente(
            certificado_usuario, ahora
        )

        return {
            "raiz_valida": raiz_valida,
            "emitido_por_admin": emision_valida,
            "vigente": vigente,
            "cadena_valida": raiz_valida and emision_valida and vigente,
        }

    @staticmethod
    def _firma_autofirmada(certificado: x509.Certificate) -> bool:
        try:
            if not isinstance(
                certificado.signature_algorithm_parameters, padding.PKCS1v15
            ):
                return False
            certificado.public_key().verify(
                certificado.signature,
                certificado.tbs_certificate_bytes,
                padding.PKCS1v15(),
                certificado.signature_hash_algorithm,
            )
            return certificado.subject == certificado.issuer
        except (InvalidSignature, ValueError, TypeError):
            return False

    @staticmethod
    def _firma_del_emisor(
        certificado: x509.Certificate, certificado_admin: x509.Certificate
    ) -> bool:
        try:
            if not isinstance(certificado.signature_algorithm_parameters, padding.PKCS1v15):
                return False
            certificado_admin.public_key().verify(
                certificado.signature,
                certificado.tbs_certificate_bytes,
                padding.PKCS1v15(),
                certificado.signature_hash_algorithm,
            )
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False

    @staticmethod
    def _esta_vigente(certificado: x509.Certificate, ahora: datetime) -> bool:
        try:
            return (
                certificado.not_valid_before_utc
                <= ahora
                <= certificado.not_valid_after_utc
            )
        except (ValueError, TypeError):
            return False
