"""Pruebas unitarias de la jerarquia POO y la criptografia."""

from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from pki import (
    ErrorCriptografia,
    FirmaElectronica,
    FirmaElectronicaAdmin,
    FirmaElectronicaUser,
)
from pki.repositorio import Repositorio
from pki.servicios import ServicioPKI, datos_identidad
from tests.conftest import (
    DATOS_ADMIN,
    DATOS_SOLICITUD,
    DATOS_USUARIO,
    SCHEMA_PATH,
)


def test_repositorio_migra_columnas_de_seguimiento_y_rechazo(tmp_path):
    schema_antiguo = SCHEMA_PATH.read_text(encoding="utf-8")
    for columna in (
        "token_hash",
        "rechazada_en",
        "motivo_rechazo",
        "datos_aprobados_en",
        "client_key_id",
    ):
        schema_antiguo = schema_antiguo.replace(f"    {columna:<18}TEXT,\n", "")
    schema_antiguo = schema_antiguo.replace(
        "    datos_aprobados_en TEXT,\n", ""
    )
    schema_antiguo = schema_antiguo.replace("    client_key_id     TEXT,\n", "")
    ruta_db = Path(tmp_path) / "pki-antigua.sqlite"
    with sqlite3.connect(ruta_db) as conexion:
        conexion.executescript(schema_antiguo)
        conexion.execute(
            """
            INSERT INTO solicitud_certificado
                (nombre, organizacion, correo, csr)
            VALUES ('Titular legado', 'Organización', 'legado@example.com', 'csr-legado')
            """
        )

    Repositorio(ruta_db, SCHEMA_PATH).inicializar()

    with sqlite3.connect(ruta_db) as conexion:
        columnas = {
            fila[1]
            for fila in conexion.execute(
                "PRAGMA table_info(solicitud_certificado)"
            ).fetchall()
        }
        legado = conexion.execute(
            """
            SELECT csr, creado_en, datos_aprobados_en
            FROM solicitud_certificado WHERE correo = 'legado@example.com'
            """
        ).fetchone()
    assert {
        "token_hash",
        "rechazada_en",
        "motivo_rechazo",
        "datos_aprobados_en",
        "client_key_id",
    } <= columnas
    assert legado[0] == "csr-legado"
    assert legado[2] == legado[1]


def datos_con_csr(datos_usuario):
    titular = FirmaElectronicaUser(**datos_identidad(datos_usuario))
    clave, llave_privada, llave_publica = titular.generar_par_de_llaves()
    csr = titular.crear_csr(clave).public_bytes(serialization.Encoding.PEM)
    return (
        {
            **datos_usuario,
            "csr": csr.decode("utf-8"),
            "client_key_id": uuid.uuid4().hex,
        },
        llave_privada,
        llave_publica,
    )


def crear_solicitud_valida(servicio, datos_usuario):
    datos, llave_privada, llave_publica = datos_con_csr(datos_usuario)
    paquete = servicio.crear_solicitud_certificado(datos)
    return {
        **paquete,
        "llave_privada": llave_privada,
        "llave_publica": llave_publica,
    }


def emitir_certificado_autorizado(servicio, datos_usuario, llave_admin):
    paquete = crear_solicitud_valida(servicio, datos_usuario)
    solicitud_id = paquete["id"]
    usuario_id = servicio.autorizar_solicitud_certificado(
        solicitud_id, llave_admin
    )
    usuario = servicio.repositorio.obtener_usuario(usuario_id)
    assert usuario is not None
    return {
        **paquete,
        "certificado": usuario["certificado"].encode("utf-8"),
    }


def test_jerarquia_y_encapsulamiento():
    assert issubclass(FirmaElectronicaAdmin, FirmaElectronica)
    assert issubclass(FirmaElectronicaUser, FirmaElectronica)
    with pytest.raises(TypeError):
        FirmaElectronica(nombre="A", organizacion="B", correo="a@b.com")

    admin = FirmaElectronicaAdmin(**DATOS_ADMIN)
    assert admin.nombre == DATOS_ADMIN["nombre"]
    admin.nombre = "Otro nombre"
    assert admin.nombre == "Otro nombre"
    with pytest.raises(ErrorCriptografia):
        admin.correo = "correo-invalido"
    with pytest.raises(ErrorCriptografia):
        admin.nombre = ""
    with pytest.raises(ErrorCriptografia):
        admin.dias_vigencia = -5
    assert admin.dias_vigencia == 1825
    assert admin.pais == "MX"


def test_llaves_y_certificado_autofirmado():
    admin = FirmaElectronicaAdmin(**DATOS_ADMIN)
    clave, privada, publica = admin.generar_par_de_llaves()
    assert clave.key_size == 2048
    assert b"BEGIN PRIVATE KEY" in privada
    assert b"BEGIN PUBLIC KEY" in publica

    csr = admin.crear_csr(clave)
    certificado = admin.emitir_certificado(csr, clave)
    assert certificado.subject == certificado.issuer
    assert certificado.subject.get_attributes_for_oid(
        x509.NameOID.COMMON_NAME
    )[0].value == DATOS_ADMIN["nombre"]
    assert admin.verificar_raiz(certificado) is True
    vigencia = certificado.not_valid_after_utc - certificado.not_valid_before_utc
    assert vigencia == timedelta(days=1825)


def test_servicio_usa_parametros_dn_fijos_de_la_guia(app):
    servicio: ServicioPKI = app.extensions["servicio"]
    admin = servicio.generar_administrador(
        {
            **DATOS_ADMIN,
            "organizacion": "Otra organización",
            "pais": "US",
            "estado": "Otro estado",
            "ciudad": "Otra ciudad",
        }
    )
    cert_admin = x509.load_pem_x509_certificate(admin["certificado"])
    nombre_oids = (
        (NameOID.ORGANIZATION_NAME, "Instituto Tecnológico de Tuxtla Gutiérrez"),
        (NameOID.COUNTRY_NAME, "MX"),
        (NameOID.STATE_OR_PROVINCE_NAME, "Chiapas"),
        (NameOID.LOCALITY_NAME, "Tuxtla Gutierrez"),
    )
    for oid, valor_esperado in nombre_oids:
        assert cert_admin.subject.get_attributes_for_oid(oid)[0].value == valor_esperado

    usuario = emitir_certificado_autorizado(
        servicio,
        {
            **DATOS_USUARIO,
            "organizacion": "Otra organización",
            "pais": "US",
            "estado": "Otro estado",
            "ciudad": "Otra ciudad",
        },
        admin["llave_privada"],
    )
    cert_usuario = x509.load_pem_x509_certificate(usuario["certificado"])
    for oid, valor_esperado in nombre_oids:
        assert cert_usuario.subject.get_attributes_for_oid(oid)[0].value == valor_esperado


def test_solicitud_requiere_csr_valido_y_no_recibe_la_llave_privada(app):
    servicio: ServicioPKI = app.extensions["servicio"]
    with pytest.raises(ErrorCriptografia, match="CSR"):
        servicio.crear_solicitud_certificado(
            {**DATOS_USUARIO, "client_key_id": uuid.uuid4().hex}
        )

    datos, llave_privada, _llave_publica = datos_con_csr(DATOS_USUARIO)
    solicitud = servicio.crear_solicitud_certificado(datos)
    pendiente = servicio.repositorio.obtener_solicitud_certificado(solicitud["id"])
    assert "llave_privada" not in solicitud
    assert pendiente["client_key_id"] == datos["client_key_id"]
    assert pendiente["csr"].startswith("-----BEGIN CERTIFICATE REQUEST-----")
    assert llave_privada not in app.config["DB_PATH"].read_bytes()

    with pytest.raises(ErrorCriptografia, match="no coincide"):
        servicio.crear_solicitud_certificado(
            {**datos, "nombre": "Nombre diferente", "client_key_id": uuid.uuid4().hex}
        )


def test_usuario_no_puede_autofirmarse():
    usuario = FirmaElectronicaUser(**DATOS_USUARIO)
    clave, _, _ = usuario.generar_par_de_llaves()
    csr = usuario.crear_csr(clave)
    with pytest.raises(ErrorCriptografia):
        usuario.emitir_certificado(csr, clave)


def test_firma_y_verificacion_independientes():
    firmante = FirmaElectronicaUser(**DATOS_USUARIO)
    clave, _, _ = firmante.generar_par_de_llaves()
    cadena = "SOLICITUD|nombre=Mario|puesto=Dev"
    firma = firmante.firmar(cadena, clave)
    assert len(firma) == 512
    assert int(firma, 16) > 0
    assert firmante.verificar_firma(cadena, firma, clave.public_key()) is True
    assert firmante.verificar_firma(cadena + " ", firma, clave.public_key()) is False
    assert firmante.verificar_firma(cadena, firma[:-2] + "00", clave.public_key()) is False
    posicion = len(firma) // 2
    caracter = "0" if firma[posicion] != "0" else "1"
    firma_alterada = firma[:posicion] + caracter + firma[posicion + 1 :]
    assert firmante.verificar_firma(cadena, firma_alterada, clave.public_key()) is False
    with pytest.raises(ErrorCriptografia):
        firmante.verificar_firma(cadena, "xyz", clave.public_key())


def test_cadena_de_confianza(app):
    servicio: ServicioPKI = app.extensions["servicio"]
    admin = servicio.generar_administrador(DATOS_ADMIN)
    usuario = emitir_certificado_autorizado(
        servicio, DATOS_USUARIO, admin["llave_privada"]
    )

    verificador = FirmaElectronicaUser(**DATOS_USUARIO)
    cert_admin = verificador.cargar_certificado(admin["certificado"])
    cert_usuario = verificador.cargar_certificado(usuario["certificado"])

    assert cert_usuario.subject != cert_usuario.issuer
    assert cert_usuario.issuer == cert_admin.subject
    resultado = verificador.verificar_cadena(cert_usuario, cert_admin)
    assert resultado == {
        "raiz_valida": True,
        "emitido_por_admin": True,
        "vigente": True,
        "cadena_valida": True,
    }
    assert verificador._esta_vigente(
        cert_usuario, datetime(2099, 1, 1, tzinfo=timezone.utc)
    ) is False


def test_regenerar_autoridad_invalida_cadena_pero_no_la_firma(app):
    servicio: ServicioPKI = app.extensions["servicio"]
    admin_v1 = servicio.generar_administrador(DATOS_ADMIN)
    usuario = emitir_certificado_autorizado(
        servicio, DATOS_USUARIO, admin_v1["llave_privada"]
    )
    solicitud = servicio.crear_solicitud(
        {**DATOS_SOLICITUD, "nombre": DATOS_USUARIO["nombre"]},
        usuario["llave_privada"],
        usuario["certificado"],
    )

    admin_v2 = servicio.generar_administrador(DATOS_ADMIN)
    assert admin_v2["certificado"] != admin_v1["certificado"]

    verificador = FirmaElectronicaUser(**DATOS_USUARIO)
    cert_usuario = verificador.cargar_certificado(usuario["certificado"])
    cert_admin_v2 = verificador.cargar_certificado(admin_v2["certificado"])
    cadena = verificador.verificar_cadena(cert_usuario, cert_admin_v2)
    assert cadena["emitido_por_admin"] is False
    assert cadena["cadena_valida"] is False
    assert (
        verificador.verificar_con_certificado(
            solicitud["cadena_original"], solicitud["firma_hex"], cert_usuario
        )
        is True
    )

    resultados = servicio.verificar_solicitudes()
    assert resultados[0]["firma_valida"] is True
    assert resultados[0]["cadena"]["cadena_valida"] is False


def test_usuario_requiere_autoridad_y_llave_correcta(app):
    servicio: ServicioPKI = app.extensions["servicio"]
    paquete = crear_solicitud_valida(servicio, DATOS_USUARIO)
    solicitud_id = paquete["id"]
    with pytest.raises(ErrorCriptografia, match="autoridad certificadora"):
        servicio.autorizar_solicitud_certificado(solicitud_id, b"llave falsa")

    admin = servicio.generar_administrador(DATOS_ADMIN)
    otra = FirmaElectronicaAdmin(**DATOS_ADMIN)
    _, privada_otra, _ = otra.generar_par_de_llaves()
    with pytest.raises(ErrorCriptografia, match="no corresponde"):
        servicio.autorizar_solicitud_certificado(solicitud_id, privada_otra)
    assert len(servicio.repositorio.listar_usuarios()) == 0
    assert len(servicio.repositorio.listar_solicitudes_certificado_pendientes()) == 1
    servicio.autorizar_solicitud_certificado(solicitud_id, admin["llave_privada"])
    assert len(servicio.repositorio.listar_usuarios()) == 1
    assert paquete["llave_privada"]
    assert admin["certificado"]


def test_solicitud_rechaza_nombre_o_correo_distintos_del_certificado(app):
    servicio: ServicioPKI = app.extensions["servicio"]
    admin = servicio.generar_administrador(DATOS_ADMIN)
    usuario = emitir_certificado_autorizado(
        servicio, DATOS_USUARIO, admin["llave_privada"]
    )

    for datos in (
        {**DATOS_SOLICITUD, "nombre": "Otra Persona"},
        {**DATOS_SOLICITUD, "correo": "otra@ittg.mx"},
    ):
        with pytest.raises(ErrorCriptografia, match="coincidir"):
            servicio.crear_solicitud(
                datos, usuario["llave_privada"], usuario["certificado"]
            )

    assert servicio.repositorio.contar_solicitudes() == 0


def test_vigencia_rechaza_fechas_antes_y_despues(app):
    servicio: ServicioPKI = app.extensions["servicio"]
    admin = servicio.generar_administrador(DATOS_ADMIN)
    certificado = x509.load_pem_x509_certificate(admin["certificado"])
    verificador = FirmaElectronicaUser(**DATOS_USUARIO)

    antes = certificado.not_valid_before_utc - timedelta(seconds=1)
    despues = certificado.not_valid_after_utc + timedelta(seconds=1)

    assert verificador._esta_vigente(certificado, antes) is False
    assert verificador._esta_vigente(certificado, despues) is False
    assert verificador._esta_vigente(certificado, certificado.not_valid_before_utc) is True
    assert verificador._esta_vigente(certificado, certificado.not_valid_after_utc) is True


def test_emision_rechaza_raiz_no_autofirmada(app):
    servicio: ServicioPKI = app.extensions["servicio"]
    admin = servicio.generar_administrador(DATOS_ADMIN)
    solicitud = crear_solicitud_valida(servicio, DATOS_USUARIO)
    titular = FirmaElectronicaUser(**DATOS_USUARIO)
    autoridad = FirmaElectronicaAdmin(**DATOS_ADMIN)
    clave_admin = autoridad.cargar_llave_privada(admin["llave_privada"])
    cert_admin = autoridad.cargar_certificado(admin["certificado"])
    csr_usuario = x509.load_pem_x509_csr(
        servicio.repositorio.obtener_solicitud_certificado(solicitud["id"])[
            "csr"
        ].encode("utf-8")
    )
    cert_usuario = titular.emitir_certificado(csr_usuario, clave_admin, cert_admin)

    datos_admin = servicio.repositorio.obtener_administrador()
    datos_admin["certificado"] = titular.exportar_certificado(cert_usuario).decode(
        "utf-8"
    )
    servicio.repositorio.guardar_administrador(datos_admin)

    with pytest.raises(ErrorCriptografia, match="raíz válida"):
        servicio.autorizar_solicitud_certificado(
            solicitud["id"],
            admin["llave_privada"],
        )
    assert solicitud["llave_privada"]


def test_cadena_rechaza_certificado_firmado_por_otro_admin(app):
    servicio: ServicioPKI = app.extensions["servicio"]
    admin_uno = servicio.generar_administrador(DATOS_ADMIN)
    usuario = emitir_certificado_autorizado(
        servicio, DATOS_USUARIO, admin_uno["llave_privada"]
    )

    admin_dos = servicio.generar_administrador(
        {**DATOS_ADMIN, "nombre": "Autoridad Distinta", "correo": "otra@ittg.mx"}
    )
    verificador = FirmaElectronicaUser(**DATOS_USUARIO)
    cert_usuario = verificador.cargar_certificado(usuario["certificado"])
    cert_admin_dos = verificador.cargar_certificado(admin_dos["certificado"])

    resultado = verificador.verificar_cadena(cert_usuario, cert_admin_dos)
    assert resultado["emitido_por_admin"] is False
    assert resultado["cadena_valida"] is False
