"""Casos de uso del sistema. Orquesta las clases de firma y el repositorio."""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from .errores import ErrorCriptografia
from .firma_admin import FirmaElectronicaAdmin
from .firma_user import FirmaElectronicaUser
from .repositorio import Repositorio

ORGANIZACION_PKI = "Instituto Tecnológico de Tuxtla Gutiérrez"
PAIS_PKI = "MX"
ESTADO_PKI = "Chiapas"
CIUDAD_PKI = "Tuxtla Gutierrez"


def datos_identidad(datos: dict[str, Any]) -> dict[str, str]:
    """Combina los campos variables del titular con los valores fijos de la guia."""
    return {
        "nombre": str(datos.get("nombre", "") or "").strip(),
        "organizacion": ORGANIZACION_PKI,
        "correo": str(datos.get("correo", "") or "").strip(),
        "unidad": str(datos.get("unidad") or "").strip(),
        "pais": PAIS_PKI,
        "estado": ESTADO_PKI,
        "ciudad": CIUDAD_PKI,
    }


def construir_cadena_original(datos: dict[str, Any]) -> str:
    """Cadena original canonica: cualquier cambio la altera y rompe la firma."""
    fecha = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return (
        "SOLICITUD_DE_EMPLEO"
        f"|nombre={datos['nombre'].strip()}"
        f"|correo={datos['correo'].strip()}"
        f"|puesto={datos['puesto'].strip()}"
        f"|experiencia={datos['experiencia'].strip()}"
        f"|fecha={fecha}"
    )


def validar_csr_identidad(
    csr: x509.CertificateSigningRequest, identidad: dict[str, str]
) -> None:
    if not csr.is_signature_valid:
        raise ErrorCriptografia("La firma de la solicitud de certificado no es válida.")
    llave_publica = csr.public_key()
    if not isinstance(llave_publica, rsa.RSAPublicKey) or llave_publica.key_size != 2048:
        raise ErrorCriptografia("La solicitud debe usar una llave pública RSA-2048.")
    titular = FirmaElectronicaUser(**identidad)
    if csr.subject != titular._nombre_distinguished():
        raise ErrorCriptografia(
            "La identidad del CSR no coincide con los datos de la solicitud."
        )


class ServicioPKI:
    """Servicios de negocio: genera material PKI y verifica solicitudes."""

    def __init__(self, repositorio: Repositorio) -> None:
        self._repositorio = repositorio

    @property
    def repositorio(self) -> Repositorio:
        return self._repositorio

    def generar_administrador(self, datos: dict[str, Any]) -> dict[str, bytes]:
        admin = FirmaElectronicaAdmin(**datos_identidad(datos))
        clave, llave_privada, llave_publica = admin.generar_par_de_llaves()
        csr = admin.crear_csr(clave)
        certificado = admin.emitir_certificado(csr, clave)
        cert_pem = admin.exportar_certificado(certificado)

        self.repositorio.guardar_administrador(
            {
                **datos_identidad(datos),
                "certificado": cert_pem.decode("utf-8"),
                "fecha_emision": certificado.not_valid_before_utc.isoformat(),
                "fecha_vencimiento": certificado.not_valid_after_utc.isoformat(),
            }
        )
        return self._paquete(llave_privada, llave_publica, cert_pem, "administrador")

    def crear_solicitud_certificado(
        self, datos: dict[str, Any]
    ) -> dict[str, Any]:
        identidad = datos_identidad(datos)
        csr_texto = str(datos.get("csr", "") or "").strip()
        client_key_id = str(datos.get("client_key_id", "") or "").strip()
        if not re.fullmatch(r"[a-f0-9]{32}", client_key_id):
            raise ErrorCriptografia("No se pudo identificar la llave local del navegador.")
        if not csr_texto:
            raise ErrorCriptografia(
                "Tu navegador no generó el CSR. Habilita WebCrypto e inténtalo otra vez."
            )
        try:
            csr = x509.load_pem_x509_csr(csr_texto.encode("utf-8"))
        except ValueError as error:
            raise ErrorCriptografia("El CSR generado por el navegador no es válido.") from error
        validar_csr_identidad(csr, identidad)
        codigo_seguimiento = secrets.token_urlsafe(32)
        solicitud_id = self.repositorio.guardar_solicitud_certificado(
            {
                **identidad,
                "csr": csr_texto,
                "client_key_id": client_key_id,
                "token_hash": hashlib.sha256(
                    codigo_seguimiento.encode("utf-8")
                ).hexdigest(),
            }
        )
        return {
            "prefijo": b"usuario",
            "id": solicitud_id,
            "codigo_seguimiento": codigo_seguimiento,
        }

    def consultar_solicitud_certificado(
        self, solicitud_id: int, codigo_seguimiento: str
    ) -> dict[str, Any]:
        token_hash = hashlib.sha256(codigo_seguimiento.encode("utf-8")).hexdigest()
        solicitud = self.repositorio.consultar_solicitud_certificado(
            solicitud_id, token_hash
        )
        if solicitud is None:
            raise ErrorCriptografia(
                "No se encontró una solicitud con ese folio y código de seguimiento."
            )
        if solicitud["rechazada_en"]:
            solicitud["estado_solicitud"] = "rechazada"
        return solicitud

    def rechazar_solicitud_certificado(
        self, solicitud_id: int, motivo: str
    ) -> None:
        motivo = motivo.strip()
        if not motivo:
            raise ErrorCriptografia("Indica el motivo del rechazo.")
        if len(motivo) > 500:
            raise ErrorCriptografia("El motivo del rechazo no puede exceder 500 caracteres.")
        try:
            self.repositorio.rechazar_solicitud_certificado(solicitud_id, motivo)
        except ValueError as error:
            raise ErrorCriptografia(str(error)) from error

    def autorizar_solicitud_certificado(
        self, solicitud_id: int, llave_admin_pem: bytes
    ) -> int:
        solicitud = self.repositorio.obtener_solicitud_certificado(solicitud_id)
        if solicitud is None:
            raise ErrorCriptografia(
                "La solicitud de certificado no existe o ya fue autorizada."
            )
        if not solicitud["csr"]:
            raise ErrorCriptografia(
                "El cliente aún no ha generado la solicitud de certificado."
            )

        admin_fila = self.repositorio.obtener_administrador()
        if admin_fila is None:
            raise ErrorCriptografia(
                "No existe una autoridad certificadora. Configúrala antes de autorizar certificados."
            )

        administrador = FirmaElectronicaUser(**datos_identidad(admin_fila))
        cert_admin = administrador.cargar_certificado(
            admin_fila["certificado"].encode("utf-8")
        )
        ahora = datetime.now(timezone.utc)
        if not administrador.verificar_raiz(cert_admin):
            raise ErrorCriptografia(
                "El certificado de administrador no es una raíz válida contra sí misma."
            )
        if not administrador._esta_vigente(cert_admin, ahora):
            raise ErrorCriptografia(
                "El certificado de administrador está vencido o aún no es vigente."
            )

        clave_admin = administrador.cargar_llave_privada(llave_admin_pem)
        if (
            clave_admin.public_key().public_numbers()
            != cert_admin.public_key().public_numbers()
        ):
            raise ErrorCriptografia(
                "La llave privada no corresponde al certificado de administrador."
            )

        try:
            csr = x509.load_pem_x509_csr(solicitud["csr"].encode("utf-8"))
        except ValueError as error:
            raise ErrorCriptografia(
                "La solicitud de certificado guardada no es un CSR válido."
            ) from error
        identidad = {
            campo: solicitud[campo]
            for campo in (
                "nombre",
                "organizacion",
                "correo",
                "pais",
                "estado",
                "ciudad",
                "unidad",
            )
        }
        validar_csr_identidad(csr, identidad)
        titular = FirmaElectronicaUser(**identidad)
        certificado = titular.emitir_certificado(csr, clave_admin, cert_admin)
        certificado_pem = titular.exportar_certificado(certificado)
        datos_usuario = {
            **identidad,
            "certificado": certificado_pem.decode("utf-8"),
            "fecha_emision": certificado.not_valid_before_utc.isoformat(),
            "fecha_vencimiento": certificado.not_valid_after_utc.isoformat(),
            "version": self.repositorio.siguiente_version_usuario(identidad["correo"]),
        }
        try:
            return self.repositorio.autorizar_solicitud_certificado(
                solicitud_id, datos_usuario
            )
        except ValueError as error:
            raise ErrorCriptografia(str(error)) from error

    def crear_solicitud(
        self,
        datos: dict[str, Any],
        llave_privada_pem: bytes,
        certificado_pem: bytes,
    ) -> dict[str, Any]:
        certificado_texto = certificado_pem.decode("utf-8", errors="replace").strip()
        usuario_fila = next(
            (
                fila
                for fila in self.repositorio.listar_usuarios()
                if fila["certificado"].strip() == certificado_texto
            ),
            None,
        )
        if usuario_fila is None:
            raise ErrorCriptografia(
                "El certificado subido no corresponde a ningún usuario registrado. "
                "Genera tu certificado en el panel de usuario antes de firmar la solicitud."
            )

        firmante = FirmaElectronicaUser(**datos_identidad(usuario_fila))
        certificado = firmante.cargar_certificado(certificado_pem)
        clave_privada = firmante.cargar_llave_privada(llave_privada_pem)
        if (
            clave_privada.public_key().public_numbers()
            != certificado.public_key().public_numbers()
        ):
            raise ErrorCriptografia(
                "La llave privada no corresponde al certificado subido. "
                "Verifica que sea el par generado junto con ese certificado."
            )

        nombres_certificado = certificado.subject.get_attributes_for_oid(
            NameOID.COMMON_NAME
        )
        correos_certificado = certificado.subject.get_attributes_for_oid(
            NameOID.EMAIL_ADDRESS
        )
        if (
            not nombres_certificado
            or datos["nombre"].strip() != nombres_certificado[0].value
            or not correos_certificado
            or datos["correo"].strip().casefold()
            != correos_certificado[0].value.casefold()
        ):
            raise ErrorCriptografia(
                "El nombre y correo de la solicitud deben coincidir con los del "
                "certificado del firmante."
            )

        cadena_original = construir_cadena_original(datos)
        firma_hex = firmante.firmar(cadena_original, clave_privada)
        solicitud_id = self.repositorio.guardar_solicitud(
            {
                "usuario_id": usuario_fila["id"],
                "nombre_solicitante": datos["nombre"].strip(),
                "correo_solicitante": datos["correo"].strip(),
                "puesto": datos["puesto"].strip(),
                "experiencia": datos["experiencia"].strip(),
                "cadena_original": cadena_original,
                "firma_hex": firma_hex,
                "certificado_usuario": certificado_texto,
            }
        )
        return {
            "id": solicitud_id,
            "firma_hex": firma_hex,
            "cadena_original": cadena_original,
            "usuario": usuario_fila["nombre"],
        }

    def verificar_solicitudes(self) -> list[dict[str, Any]]:
        admin_fila = self.repositorio.obtener_administrador()
        verificado = FirmaElectronicaUser(nombre="Verificador", organizacion="PKI", correo="verificador@intranet.local")
        if admin_fila is None:
            cert_admin = None
        else:
            cert_admin = verificado.cargar_certificado(
                admin_fila["certificado"].encode("utf-8")
            )

        resultados = []
        for solicitud in self.repositorio.listar_solicitudes():
            cert_usuario = verificado.cargar_certificado(
                solicitud["certificado_usuario"].encode("utf-8")
            )
            firma_valida = verificado.verificar_con_certificado(
                solicitud["cadena_original"], solicitud["firma_hex"], cert_usuario
            )
            if cert_admin is None:
                cadena = {
                    "raiz_valida": False,
                    "emitido_por_admin": False,
                    "vigente": False,
                    "cadena_valida": False,
                }
            else:
                cadena = verificado.verificar_cadena(cert_usuario, cert_admin)

            resultados.append(
                {
                    **solicitud,
                    "firma_valida": firma_valida,
                    "cadena": cadena,
                    "huella_certificado": verificado.resumen(
                        solicitud["certificado_usuario"].encode("utf-8")
                    ),
                    "emisor": cert_usuario.issuer.rfc4514_string(),
                    "sujeto": cert_usuario.subject.rfc4514_string(),
                }
            )
        return resultados

    @staticmethod
    def _paquete(
        llave_privada: bytes,
        llave_publica: bytes,
        certificado: bytes,
        prefijo: str,
    ) -> dict[str, bytes]:
        return {
            "llave_privada": llave_privada,
            "llave_publica": llave_publica,
            "certificado": certificado,
            "prefijo": prefijo.encode("utf-8"),
        }
