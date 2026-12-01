"""Pruebas de integracion del flujo completo via HTTP."""

from __future__ import annotations

import base64
import io
import re
import sqlite3
import zipfile

from tests.conftest import DATOS_ADMIN, DATOS_SOLICITUD, DATOS_USUARIO


def descargas_del_html(html: str) -> dict[str, bytes]:
    coincidencia = re.search(
        r'id="descarga-auto"[^>]*href="data:application/zip;base64,([^"]+)"', html
    )
    assert coincidencia, "No se encontro el paquete descargable"
    datos = base64.b64decode(coincidencia.group(1))
    with zipfile.ZipFile(io.BytesIO(datos)) as comprimido:
        return {nombre: comprimido.read(nombre) for nombre in comprimido.namelist()}


def subir(cliente, ruta: str, datos: dict, archivos: dict):
    contenido = {
        **datos,
        **{
            campo: (io.BytesIO(bytes), nombre)
            for campo, (nombre, bytes) in archivos.items()
        },
    }
    return cliente.post(ruta, data=contenido, content_type="multipart/form-data")


def test_paginas_principales(cliente):
    for ruta in ("/", "/administrador", "/usuario", "/solicitud", "/revision"):
        respuesta = cliente.get(ruta)
        assert respuesta.status_code == 200, ruta
    assert b"Autoridad certificadora" in cliente.get("/").data
    assert "Todavía no hay solicitudes" in cliente.get("/revision").get_data(as_text=True)


def test_formularios_muestran_datos_fijos_y_requisito_de_identidad(cliente):
    campos_fijos = ('name="organizacion"', 'name="pais"', 'name="estado"', 'name="ciudad"')
    administrador = cliente.get("/administrador").get_data(as_text=True)
    usuario = cliente.get("/usuario").get_data(as_text=True)
    solicitud = cliente.get("/solicitud").get_data(as_text=True)

    for campo in campos_fijos:
        assert campo not in administrador
        assert campo not in usuario
    assert "Instituto Tecnológico de Tuxtla Gutiérrez" in administrador
    assert "Instituto Tecnológico de Tuxtla Gutiérrez" in usuario
    assert "deben coincidir con la identidad del certificado" in solicitud


def test_admin_genera_tres_archivos_y_no_guarda_llave(cliente, app):
    respuesta = cliente.post("/administrador", data=DATOS_ADMIN)
    assert respuesta.status_code == 200
    assert "no-store" in respuesta.headers["Cache-Control"]
    html = respuesta.get_data(as_text=True)
    archivos = descargas_del_html(html)
    assert len(archivos) == 3
    assert any("_llave_privada.pem" in n for n in archivos)
    assert any("_llave_publica.pem" in n for n in archivos)
    assert any("_certificado.pem" in n for n in archivos)

    privada = next(v for k, v in archivos.items() if "llave_privada" in k)
    contenido_db = app.config["DB_PATH"].read_bytes()
    assert b"BEGIN PRIVATE KEY" not in contenido_db
    assert privada not in contenido_db
    assert b"BEGIN CERTIFICATE" in contenido_db


def test_usuario_sin_autoridad_falla_con_mensaje(cliente):
    respuesta = subir(
        cliente,
        "/usuario",
        DATOS_USUARIO,
        {"llave_admin": ("llave.pem", b"contenido falso")},
    )
    assert respuesta.status_code == 302
    pagina = cliente.get("/usuario", follow_redirects=True)
    assert "todavía no existe un certificado de administrador" in pagina.get_data(
        as_text=True
    ).lower()


def test_flujo_completo_y_verificacion_independiente(cliente, app):
    paquete_admin = descargas_del_html(
        cliente.post("/administrador", data=DATOS_ADMIN).get_data(as_text=True)
    )
    llave_admin = next(v for k, v in paquete_admin.items() if "llave_privada" in k)

    respuesta_usuario = subir(
        cliente,
        "/usuario",
        DATOS_USUARIO,
        {"llave_admin": ("admin_privada.pem", llave_admin)},
    )
    assert respuesta_usuario.status_code == 200
    assert "no-store" in respuesta_usuario.headers["Cache-Control"]
    paquete_usuario = descargas_del_html(respuesta_usuario.get_data(as_text=True))
    llave_usuario = next(v for k, v in paquete_usuario.items() if "llave_privada" in k)
    cert_usuario = next(v for k, v in paquete_usuario.items() if "certificado" in k)

    contenido_db = app.config["DB_PATH"].read_bytes()
    assert llave_usuario not in contenido_db
    assert b"BEGIN PRIVATE KEY" not in contenido_db

    resultado_solicitud = subir(
        cliente,
        "/solicitud",
        DATOS_SOLICITUD,
        {
            "llave_privada": ("usuario_privada.pem", llave_usuario),
            "certificado": ("usuario_certificado.pem", cert_usuario),
        },
    )
    assert resultado_solicitud.status_code == 200
    assert b"Solicitud enviada correctamente" in resultado_solicitud.data

    revision = cliente.get("/revision")
    assert revision.status_code == 200
    texto = revision.get_data(as_text=True)
    assert "VÁLIDA" in texto
    assert "CONFIABLE" in texto
    assert "NO VÁLIDA" not in texto
    assert "NO CONFIABLE" not in texto

    with sqlite3.connect(app.config["DB_PATH"]) as conexion:
        conexion.execute(
            "UPDATE solicitud SET cadena_original = cadena_original || ' x' WHERE id = 1"
        )
    texto = cliente.get("/revision").get_data(as_text=True)
    assert "NO VÁLIDA" in texto
    assert "NO CONFIABLE" not in texto

    cliente.post("/administrador", data=DATOS_ADMIN)
    texto = cliente.get("/revision").get_data(as_text=True)
    assert "NO VÁLIDA" in texto
    assert "NO CONFIABLE" in texto


def test_llave_privada_incorrecta_al_firmar(cliente):
    paquete_admin = descargas_del_html(
        cliente.post("/administrador", data=DATOS_ADMIN).get_data(as_text=True)
    )
    llave_admin = next(v for k, v in paquete_admin.items() if "llave_privada" in k)
    paquete_usuario = descargas_del_html(
        subir(
            cliente,
            "/usuario",
            DATOS_USUARIO,
            {"llave_admin": ("admin.pem", llave_admin)},
        ).get_data(as_text=True)
    )
    cert_usuario = next(v for k, v in paquete_usuario.items() if "certificado" in k)
    otra = descargas_del_html(
        cliente.post("/administrador", data=DATOS_ADMIN).get_data(as_text=True)
    )
    llave_otra = next(v for k, v in otra.items() if "llave_privada" in k)

    respuesta = subir(
        cliente,
        "/solicitud",
        DATOS_SOLICITUD,
        {
            "llave_privada": ("otra.pem", llave_otra),
            "certificado": ("usuario.pem", cert_usuario),
        },
    )
    assert respuesta.status_code == 302
    texto = cliente.get("/solicitud", follow_redirects=True).get_data(as_text=True)
    assert "no corresponde al certificado" in texto
