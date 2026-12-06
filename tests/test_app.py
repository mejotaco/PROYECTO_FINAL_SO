"""Pruebas de integracion del flujo completo via HTTP."""

from __future__ import annotations

import base64
import io
import re
import sqlite3
import uuid
import zipfile
from urllib.parse import unquote

from cryptography.hazmat.primitives import serialization
from pki.firma_user import FirmaElectronicaUser
from pki.servicios import datos_identidad
from tests.conftest import DATOS_ADMIN, DATOS_SOLICITUD, DATOS_USUARIO


def descargas_del_html(html: str) -> dict[str, bytes]:
    coincidencia = re.search(
        r'id="descarga-paquete"[^>]*href="data:application/zip;base64,([^"]+)"', html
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


def datos_usuario_con_csr(datos):
    titular = FirmaElectronicaUser(**datos_identidad(datos))
    clave, llave_privada, _llave_publica = titular.generar_par_de_llaves()
    csr = titular.crear_csr(clave).public_bytes(serialization.Encoding.PEM)
    return {
        **datos,
        "csr": csr.decode("utf-8"),
        "client_key_id": uuid.uuid4().hex,
    }, llave_privada


def crear_certificado_autorizado(cliente, app):
    paquete_admin = descargas_del_html(
        cliente.post("/administrador", data=DATOS_ADMIN).get_data(as_text=True)
    )
    llave_admin = next(v for k, v in paquete_admin.items() if "llave_privada" in k)
    datos_usuario, llave_usuario = datos_usuario_con_csr(DATOS_USUARIO)
    respuesta_usuario = cliente.post("/usuario", data=datos_usuario)
    assert respuesta_usuario.status_code == 200
    assert "no-store" in respuesta_usuario.headers["Cache-Control"]
    html_usuario = respuesta_usuario.get_data(as_text=True)
    assert 'id="descarga-paquete"' not in html_usuario
    assert b"BEGIN PRIVATE KEY" not in respuesta_usuario.data
    folio = int(re.search(r'id="folio-seguimiento">(\d+)', html_usuario).group(1))
    codigo = re.search(
        r'id="codigo-seguimiento">([^<]+)</code>', html_usuario
    ).group(1)
    descarga_seguimiento = re.search(
        r'href="(data:text/plain;charset=utf-8,[^"]+)"\s+download="([^"]+\.txt)"',
        html_usuario,
    )
    assert descarga_seguimiento
    texto_seguimiento = unquote(descarga_seguimiento.group(1).split(",", 1)[1])
    assert texto_seguimiento == (
        f"Folio: {folio}\nCódigo de seguimiento: {codigo}"
    )
    assert descarga_seguimiento.group(2) == f"seguimiento_{folio}.txt"
    solicitudes = app.extensions["repositorio"].listar_solicitudes_certificado_pendientes()
    assert len(solicitudes) == 1
    assert solicitudes[0]["csr"].startswith("-----BEGIN CERTIFICATE REQUEST-----")
    assert solicitudes[0]["client_key_id"] == datos_usuario["client_key_id"]
    assert codigo.encode("utf-8") not in app.config["DB_PATH"].read_bytes()
    assert llave_usuario not in app.config["DB_PATH"].read_bytes()
    panel_admin = cliente.get("/administrador/certificados").get_data(as_text=True)
    assert DATOS_USUARIO["correo"] in panel_admin
    assert "Aprobar datos, firmar CSR y emitir certificado" in panel_admin
    pendiente = cliente.post(
        "/usuario/seguimiento",
        data={"solicitud_id": folio, "codigo_seguimiento": codigo},
    ).get_data(as_text=True)
    assert "Pendiente de firma del administrador" in pendiente
    assert "Preparar descargas" not in pendiente
    certificado_pendiente = cliente.post(
        "/usuario/certificado",
        data={"solicitud_id": folio, "codigo_seguimiento": codigo},
    )
    assert certificado_pendiente.status_code == 302
    assert app.extensions["repositorio"].listar_usuarios() == []
    autorizacion = subir(
        cliente,
        "/administrador/certificados",
        {"solicitud_id": str(solicitudes[0]["id"]), "accion": "autorizar"},
        {"llave_admin": ("admin_privada.pem", llave_admin)},
    )
    assert autorizacion.status_code == 302
    autorizado = cliente.post(
        "/usuario/seguimiento",
        data={"solicitud_id": folio, "codigo_seguimiento": codigo},
    ).get_data(as_text=True)
    assert "Autorizada" in autorizado
    assert "Preparar descargas" in autorizado
    assert "BEGIN PRIVATE KEY" not in autorizado
    respuesta_certificado = cliente.post(
        "/usuario/certificado",
        data={"solicitud_id": folio, "codigo_seguimiento": codigo},
    )
    assert respuesta_certificado.status_code == 200
    assert respuesta_certificado.mimetype == "application/x-pem-file"
    return llave_usuario, respuesta_certificado.data


def test_paginas_principales(cliente):
    for ruta in (
        "/",
        "/administrador",
        "/administrador/certificados",
        "/usuario",
        "/usuario/seguimiento",
        "/solicitud",
        "/revision",
    ):
        respuesta = cliente.get(ruta)
        assert respuesta.status_code == 200, ruta
    portada = cliente.get("/").get_data(as_text=True)
    assert portada.count('href="/administrador"') == 1
    assert portada.count('href="/usuario"') == 1
    assert "Todavía no hay solicitudes" in cliente.get("/revision").get_data(as_text=True)


def test_navegacion_separada_por_area(cliente):
    def enlaces_principales(ruta):
        html = cliente.get(ruta).get_data(as_text=True)
        coincidencia = re.search(
            r'<nav aria-label="Navegación principal">(.*?)</nav>',
            html,
            re.DOTALL,
        )
        assert coincidencia
        return coincidencia.group(1)

    administracion = enlaces_principales("/administrador")
    autorizaciones = enlaces_principales("/administrador/certificados")
    clientes = enlaces_principales("/usuario")
    seguimiento = enlaces_principales("/usuario/seguimiento")
    firma_cliente = enlaces_principales("/solicitud")

    assert 'href="/administrador"' in administracion
    assert 'href="/revision"' in administracion
    assert 'href="/administrador/certificados"' in administracion
    assert 'href="/usuario"' not in administracion
    assert 'href="/solicitud"' not in administracion
    assert 'class="menu-principal" href="/">Volver al menú principal</a>' in administracion
    assert 'href="/administrador"' in autorizaciones
    assert 'href="/usuario"' not in autorizaciones
    assert 'class="menu-principal" href="/">Volver al menú principal</a>' in autorizaciones

    for enlaces in (clientes, seguimiento, firma_cliente):
        assert 'href="/usuario"' in enlaces
        assert 'href="/usuario/seguimiento"' in enlaces
        assert 'href="/solicitud"' in enlaces
        assert 'href="/administrador"' not in enlaces
        assert 'href="/revision"' not in enlaces
        assert 'class="menu-principal" href="/">Volver al menú principal</a>' in enlaces

    portada = cliente.get("/").get_data(as_text=True)
    assert portada.count('href="/administrador"') == 1
    assert portada.count('href="/usuario"') == 1


def test_pantallas_sin_paneles_repetidos(cliente):
    administrador = cliente.get("/administrador").get_data(as_text=True)
    autorizaciones = cliente.get("/administrador/certificados").get_data(as_text=True)
    usuario = cliente.get("/usuario").get_data(as_text=True)
    solicitud = cliente.get("/solicitud").get_data(as_text=True)

    assert "Certificados pendientes" not in administrador
    assert "Autorizar certificados" in autorizaciones
    assert "flujo-trabajo" not in administrador
    assert "flujo-trabajo" not in usuario
    assert "¿Cómo funciona?" not in usuario
    assert "Cómo se firma" not in solicitud
    assert "Certificados autorizados" not in usuario


def test_formularios_muestran_datos_fijos_y_requisito_de_identidad(cliente):
    campos_fijos = ('name="organizacion"', 'name="pais"', 'name="estado"', 'name="ciudad"')
    administrador = cliente.get("/administrador").get_data(as_text=True)
    usuario = cliente.get("/usuario").get_data(as_text=True)
    solicitud = cliente.get("/solicitud").get_data(as_text=True)

    for campo in campos_fijos:
        assert campo not in administrador
        assert campo not in usuario
    assert "Instituto Tecnológico de Tuxtla Gutiérrez" in administrador
    assert "se asignan automáticamente" in usuario
    assert 'name="llave_admin"' not in usuario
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
    assert 'data-descarga-automatica' in html


def test_usuario_advierte_regeneracion_de_certificado(cliente, app):
    llave_usuario, cert_usuario = crear_certificado_autorizado(cliente, app)
    pagina = cliente.get("/usuario").get_data(as_text=True)
    assert "Advertencia al regenerar tu certificado" in pagina
    assert "Las firmas realizadas con tu par anterior" in pagina
    assert 'data-confirm=' in pagina


def test_usuario_sin_autoridad_falla_con_mensaje(cliente):
    respuesta = cliente.post("/usuario", data=DATOS_USUARIO)
    assert respuesta.status_code == 302
    pagina = cliente.get("/usuario", follow_redirects=True)
    assert "todavía no existe un certificado de administrador" in pagina.get_data(
        as_text=True
    ).lower()


def test_rechazo_y_codigo_de_seguimiento_invalido(cliente):
    descargas_admin = descargas_del_html(
        cliente.post("/administrador", data=DATOS_ADMIN).get_data(as_text=True)
    )
    llave_admin = next(
        valor for nombre, valor in descargas_admin.items() if "llave_privada" in nombre
    )
    datos_usuario, _llave_usuario = datos_usuario_con_csr(DATOS_USUARIO)
    respuesta = cliente.post("/usuario", data=datos_usuario)
    html = respuesta.get_data(as_text=True)
    folio = int(re.search(r'id="folio-seguimiento">(\d+)', html).group(1))
    codigo = re.search(r'id="codigo-seguimiento">([^<]+)</code>', html).group(1)

    invalido = cliente.post(
        "/usuario/seguimiento",
        data={"solicitud_id": folio, "codigo_seguimiento": "codigo-incorrecto"},
    ).get_data(as_text=True)
    assert "No se encontró una solicitud" in invalido

    rechazo = cliente.post(
        "/administrador/certificados",
        data={
            "solicitud_id": folio,
            "accion": "rechazar",
            "motivo_rechazo": "Verifica los datos enviados.",
        },
    )
    assert rechazo.status_code == 302
    estado = cliente.post(
        "/usuario/seguimiento",
        data={"solicitud_id": folio, "codigo_seguimiento": codigo},
    ).get_data(as_text=True)
    assert "Rechazada" in estado
    assert "Verifica los datos enviados." in estado

    autorizar = subir(
        cliente,
        "/administrador/certificados",
        {"solicitud_id": str(folio)},
        {"llave_admin": ("admin_privada.pem", llave_admin)},
    )
    assert autorizar.status_code == 302
    estado = cliente.post(
        "/usuario/seguimiento",
        data={"solicitud_id": folio, "codigo_seguimiento": codigo},
    ).get_data(as_text=True)
    assert "Rechazada" in estado
    assert "Verifica los datos enviados." in estado


def test_flujo_completo_y_verificacion_independiente(cliente, app):
    llave_usuario, cert_usuario = crear_certificado_autorizado(cliente, app)

    contenido_db = app.config["DB_PATH"].read_bytes()
    assert llave_usuario not in contenido_db
    assert b"BEGIN PRIVATE KEY" not in contenido_db
    assert b"BEGIN CERTIFICATE REQUEST" in contenido_db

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


def test_llave_privada_incorrecta_al_firmar(cliente, app):
    _, cert_usuario = crear_certificado_autorizado(cliente, app)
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
