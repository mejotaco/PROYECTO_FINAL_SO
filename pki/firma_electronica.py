"""Clase abstracta FirmaElectronica.

Implementa la logica comun del esquema PKI interno: generacion del par de llaves,
derivacion de la llave publica, construccion del CSR, firma de documentos y
verificacion criptografica. Las subclases definen *quien* firma el certificado.
"""

from __future__ import annotations

import hashlib
import re
from abc import ABC, abstractmethod
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from .errores import ErrorCriptografia

_CORREO_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class FirmaElectronica(ABC):
    """Contrato y comportamiento compartido por el administrador y los usuarios."""

    DIGEST_ALG = "sha512"
    PRIVATE_KEY_BITS = 2048
    TIPO_LLAVE = "RSA"
    DIAS_VIGENCIA = 1825

    def __init__(
        self,
        nombre: str,
        organizacion: str,
        correo: str,
        unidad: str = "",
        pais: str = "MX",
        estado: str = "Chiapas",
        ciudad: str = "Tuxtla Gutierrez",
        dias_vigencia: int = DIAS_VIGENCIA,
    ) -> None:
        self.nombre = nombre
        self.organizacion = organizacion
        self.correo = correo
        self.unidad = unidad
        self.pais = pais
        self.estado = estado
        self.ciudad = ciudad
        self.dias_vigencia = dias_vigencia

    # ------------------------------------------------------------------
    # Encapsulamiento: atributos privados + getters y setters
    # ------------------------------------------------------------------
    @staticmethod
    def _texto_requerido(valor: str, campo: str) -> str:
        if not isinstance(valor, str) or not valor.strip():
            raise ErrorCriptografia(f"El campo '{campo}' es obligatorio.")
        return valor.strip()

    @property
    def nombre(self) -> str:
        return self._nombre

    @nombre.setter
    def nombre(self, valor: str) -> None:
        self._nombre = self._texto_requerido(valor, "nombre")

    @property
    def organizacion(self) -> str:
        return self._organizacion

    @organizacion.setter
    def organizacion(self, valor: str) -> None:
        self._organizacion = self._texto_requerido(valor, "organización")

    @property
    def correo(self) -> str:
        return self._correo

    @correo.setter
    def correo(self, valor: str) -> None:
        correo = self._texto_requerido(valor, "correo")
        if not _CORREO_RE.match(correo):
            raise ErrorCriptografia("El correo electrónico no tiene un formato válido.")
        self._correo = correo

    @property
    def unidad(self) -> str:
        return self._unidad

    @unidad.setter
    def unidad(self, valor: str) -> None:
        self._unidad = (valor or "").strip()

    @property
    def pais(self) -> str:
        return self._pais

    @pais.setter
    def pais(self, valor: str) -> None:
        pais = self._texto_requerido(valor, "país")
        pais = pais.encode("ascii", "ignore").decode("ascii")[:2].upper()
        if len(pais) != 2:
            raise ErrorCriptografia("El país debe indicarse con dos letras (ej. MX).")
        self._pais = pais

    @property
    def estado(self) -> str:
        return self._estado

    @estado.setter
    def estado(self, valor: str) -> None:
        self._estado = self._texto_requerido(valor, "estado")

    @property
    def ciudad(self) -> str:
        return self._ciudad

    @ciudad.setter
    def ciudad(self, valor: str) -> None:
        self._ciudad = self._texto_requerido(valor, "ciudad")

    @property
    def dias_vigencia(self) -> int:
        return self._dias_vigencia

    @dias_vigencia.setter
    def dias_vigencia(self, valor: int) -> None:
        try:
            dias = int(valor)
        except (TypeError, ValueError):
            raise ErrorCriptografia("La vigencia debe ser un número entero de días.")
        if dias < 1 or dias > 36500:
            raise ErrorCriptografia("La vigencia debe estar entre 1 y 36500 días.")
        self._dias_vigencia = dias

    # ------------------------------------------------------------------
    # Llaves, CSR y certificados
    # ------------------------------------------------------------------
    def generar_par_de_llaves(self) -> tuple[rsa.RSAPrivateKey, bytes, bytes]:
        """Genera RSA-2048 y devuelve (clave, PEM privado, PEM público)."""
        clave = rsa.generate_private_key(
            public_exponent=65537, key_size=self.PRIVATE_KEY_BITS
        )
        return (
            clave,
            self.exportar_llave_privada(clave),
            self.exportar_llave_publica(clave),
        )

    def exportar_llave_privada(self, clave: rsa.RSAPrivateKey) -> bytes:
        return clave.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def exportar_llave_publica(self, clave: rsa.RSAPrivateKey) -> bytes:
        return clave.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def cargar_llave_privada(self, contenido: bytes) -> rsa.RSAPrivateKey:
        try:
            clave = serialization.load_pem_private_key(contenido, password=None)
        except (ValueError, TypeError):
            raise ErrorCriptografia(
                "El archivo de llave privada no es válido o está cifrado. "
                "Debe ser un archivo PEM sin contraseña."
            )
        if not isinstance(clave, rsa.RSAPrivateKey):
            raise ErrorCriptografia("La llave privada debe ser de tipo RSA.")
        return clave

    def cargar_llave_publica(self, contenido: bytes) -> rsa.RSAPublicKey:
        try:
            clave = serialization.load_pem_public_key(contenido)
        except (ValueError, TypeError):
            raise ErrorCriptografia("El archivo de llave pública no es un PEM válido.")
        if not isinstance(clave, rsa.RSAPublicKey):
            raise ErrorCriptografia("La llave pública debe ser de tipo RSA.")
        return clave

    def _nombre_distinguished(self) -> x509.Name:
        atributos = [
            x509.NameAttribute(NameOID.COUNTRY_NAME, self.pais),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, self.estado),
            x509.NameAttribute(NameOID.LOCALITY_NAME, self.ciudad),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, self.organizacion),
        ]
        if self.unidad:
            atributos.append(
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, self.unidad)
            )
        atributos.append(x509.NameAttribute(NameOID.COMMON_NAME, self.nombre))
        atributos.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, self.correo))
        return x509.Name(atributos)

    def crear_csr(self, clave_privada: rsa.RSAPrivateKey) -> x509.CertificateSigningRequest:
        """Crea la solicitud de firma con la identidad y la llave publica del titular."""
        return (
            x509.CertificateSigningRequestBuilder()
            .subject_name(self._nombre_distinguished())
            .add_extension(
                x509.SubjectAlternativeName([x509.RFC822Name(self.correo)]),
                critical=False,
            )
            .sign(clave_privada, hashes.SHA512())
        )

    def cargar_certificado(self, contenido: bytes) -> x509.Certificate:
        try:
            return x509.load_pem_x509_certificate(contenido)
        except ValueError:
            raise ErrorCriptografia(
                "El archivo de certificado no es un PEM X.509 válido."
            )

    def exportar_certificado(self, certificado: x509.Certificate) -> bytes:
        return certificado.public_bytes(serialization.Encoding.PEM)

    @staticmethod
    def _verificar_firma_certificado(
        certificado: x509.Certificate, certificado_emisor: x509.Certificate
    ) -> bool:
        try:
            if not isinstance(
                certificado.signature_algorithm_parameters, padding.PKCS1v15
            ) or not isinstance(certificado.signature_hash_algorithm, hashes.SHA512):
                return False
            llave_publica = certificado_emisor.public_key()
            if not isinstance(llave_publica, rsa.RSAPublicKey):
                return False
            llave_publica.verify(
                certificado.signature,
                certificado.tbs_certificate_bytes,
                padding.PKCS1v15(),
                hashes.SHA512(),
            )
            return True
        except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
            return False

    def verificar_raiz(self, certificado_admin: x509.Certificate) -> bool:
        """Comprueba que la raiz sea autofirmada con RSA y SHA-512."""
        return (
            certificado_admin.subject == certificado_admin.issuer
            and self._verificar_firma_certificado(certificado_admin, certificado_admin)
        )

    def _construir_certificado(
        self,
        csr: x509.CertificateSigningRequest,
        clave_firmante: rsa.RSAPrivateKey,
        emisor: x509.Name,
        clave_emisor_publica: rsa.RSAPublicKey,
        es_autoridad: bool,
    ) -> x509.Certificate:
        ahora = datetime.now(timezone.utc)
        inicio_vigencia = ahora - timedelta(minutes=5)
        return (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(emisor)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(inicio_vigencia)
            .not_valid_after(inicio_vigencia + timedelta(days=self.dias_vigencia))
            .add_extension(
                x509.BasicConstraints(ca=es_autoridad, path_length=None), critical=True
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=es_autoridad,
                    crl_sign=es_autoridad,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(clave_emisor_publica),
                critical=False,
            )
            .sign(clave_firmante, hashes.SHA512())
        )

    @abstractmethod
    def emitir_certificado(
        self,
        csr: x509.CertificateSigningRequest,
        clave_firmante: rsa.RSAPrivateKey,
        certificado_emisor: x509.Certificate | None = None,
    ) -> x509.Certificate:
        """Firma el CSR. Cada subclase decide quien actua como emisor."""

    # ------------------------------------------------------------------
    # Firma y verificacion de documentos
    # ------------------------------------------------------------------
    def firmar(self, cadena_original: str, clave_privada: rsa.RSAPrivateKey) -> str:
        if not cadena_original:
            raise ErrorCriptografia("No existe una cadena original para firmar.")
        firma = clave_privada.sign(
            cadena_original.encode("utf-8"), padding.PKCS1v15(), hashes.SHA512()
        )
        return firma.hex()

    def verificar_firma(
        self,
        cadena_original: str,
        firma_hex: str,
        llave_publica: rsa.RSAPublicKey,
    ) -> bool:
        try:
            firma = bytes.fromhex((firma_hex or "").strip())
        except ValueError:
            raise ErrorCriptografia("La firma guardada no tiene formato hexadecimal.")
        try:
            llave_publica.verify(
                firma,
                cadena_original.encode("utf-8"),
                padding.PKCS1v15(),
                hashes.SHA512(),
            )
            return True
        except InvalidSignature:
            return False

    def verificar_con_certificado(
        self,
        cadena_original: str,
        firma_hex: str,
        certificado: x509.Certificate,
    ) -> bool:
        return self.verificar_firma(
            cadena_original, firma_hex, certificado.public_key()
        )

    def resumen(self, contenido: bytes) -> str:
        """Huella SHA-512 utilizable en la interfaz (no es la firma)."""
        return hashlib.sha512(contenido).hexdigest()

    def __str__(self) -> str:
        return f"{self.__class__.__name__}(nombre={self.nombre!r}, correo={self.correo!r})"
