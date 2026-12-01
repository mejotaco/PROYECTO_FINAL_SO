"""Aplicacion web de firma digital interna (PKI de un solo nivel)."""

from __future__ import annotations

import base64
import hashlib
import io
import os
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)

from pki.errores import ErrorCriptografia
from pki.repositorio import Repositorio
from pki.servicios import ServicioPKI

BASE_DIR = Path(__file__).resolve().parent
CONFIG_POR_DEFECTO = {
    "DB_PATH": BASE_DIR / "database" / "pki.sqlite",
    "SCHEMA_PATH": BASE_DIR / "database" / "schema.sql",
    "MAX_CONTENT_LENGTH": 2 * 1024 * 1024,
}


def crear_app(config: dict[str, Any] | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(CONFIG_POR_DEFECTO)
    app.config.update(config or {})
    app.secret_key = os.environ.get("SECRET_KEY", "pki-interna-clave-de-desarrollo")

    repositorio = Repositorio(app.config["DB_PATH"], app.config["SCHEMA_PATH"])
    repositorio.inicializar()
    servicio = ServicioPKI(repositorio)
    app.extensions["repositorio"] = repositorio
    app.extensions["servicio"] = servicio

    @app.errorhandler(413)
    def archivo_demasiado_grande(_error):
        flash("El archivo es demasiado grande (máximo 2 MB).", "error")
        return redirect(request.referrer or url_for("indice"))

    def leer_archivo(campo: str, etiqueta: str) -> bytes:
        archivo = request.files.get(campo)
        if archivo is None or not archivo.filename:
            raise ErrorCriptografia(f"Debes seleccionar el archivo de {etiqueta}.")
        contenido = archivo.read()
        if not contenido:
            raise ErrorCriptografia(f"El archivo de {etiqueta} está vacío.")
        if len(contenido) > 100_000:
            raise ErrorCriptografia(
                f"El archivo de {etiqueta} es demasiado grande; debe ser un PEM de texto."
            )
        return contenido

    def preparar_descargas(paquete: dict[str, bytes]) -> dict[str, Any]:
        prefijo = paquete["prefijo"].decode("utf-8")
        sufijo = datetime.now().strftime("%Y%m%d_%H%M%S")
        base = f"{prefijo}_{sufijo}"
        archivos = [
            (
                f"{base}_llave_privada.pem",
                paquete["llave_privada"],
                "Llave privada (guárdala en lugar seguro)",
            ),
            (
                f"{base}_llave_publica.pem",
                paquete["llave_publica"],
                "Llave pública",
            ),
            (
                f"{base}_certificado.pem",
                paquete["certificado"],
                "Certificado X.509",
            ),
        ]
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as comprimido:
            for nombre, contenido, _ in archivos:
                comprimido.writestr(nombre, contenido)
        zip_base64 = base64.b64encode(buffer.getvalue()).decode("ascii")
        return {
            "archivos": [
                {
                    "nombre": nombre,
                    "descripcion": descripcion,
                    "url": "data:application/x-pem-file;base64,"
                    + base64.b64encode(contenido).decode("ascii"),
                }
                for nombre, contenido, descripcion in archivos
            ],
            "zip_url": "data:application/zip;base64," + zip_base64,
            "zip_nombre": f"{base}_material_pki.zip",
        }

    def resultado_con_llaves(**contexto: Any) -> tuple[str, dict[str, str]]:
        return render_template("resultado.html", **contexto), {
            "Cache-Control": "no-store, no-cache, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
        }

    def validar_solicitud(datos: dict[str, Any]) -> None:
        for campo, etiqueta in (
            ("nombre", "nombre del solicitante"),
            ("correo", "correo del solicitante"),
            ("puesto", "puesto solicitado"),
        ):
            if not str(datos.get(campo, "")).strip():
                raise ErrorCriptografia(f"El campo {etiqueta} es obligatorio.")

    @app.route("/")
    def indice():
        admin = repositorio.obtener_administrador()
        contexto = {
            "administrador": admin,
            "total_usuarios": len(repositorio.listar_usuarios()),
            "total_solicitudes": repositorio.contar_solicitudes(),
        }
        return render_template("indice.html", **contexto)

    @app.route("/administrador", methods=["GET", "POST"])
    def administrador():
        if request.method == "POST":
            regenerando = repositorio.obtener_administrador() is not None
            try:
                paquete = servicio.generar_administrador(request.form)
            except ErrorCriptografia as error:
                flash(str(error), "error")
                return redirect(url_for("administrador"))
            descargas = preparar_descargas(paquete)
            mensaje = (
                "Autoridad regenerada. Las firmas y certificados anteriores ya no son confiables."
                if regenerando
                else "Certificado autofirmado de la autoridad creado correctamente."
            )
            flash(mensaje, "error" if regenerando else "exito")
            return resultado_con_llaves(
                titulo="Material de la autoridad certificadora",
                subtitulo="Tus tres archivos están listos para descargar.",
                descargas=descargas,
                advertencia=(
                    "Has regenerado la autoridad: todos los certificados de usuario "
                    "emitidos antes dejarán de verificarse. La cadena de confianza "
                    "completa depende de esta nueva llave."
                    if regenerando
                    else None
                ),
                volver=url_for("administrador"),
            )
        return render_template(
            "administrador.html", administrador=repositorio.obtener_administrador()
        )

    @app.route("/usuario", methods=["GET", "POST"])
    def usuario():
        if request.method == "POST":
            admin = repositorio.obtener_administrador()
            if admin is None:
                flash(
                    "No se puede emitir tu certificado: todavía no existe un "
                    "certificado de administrador. Genera primero la autoridad.",
                    "error",
                )
                return redirect(url_for("usuario"))
            try:
                llave_admin = leer_archivo("llave_admin", "llave privada del administrador")
                paquete = servicio.generar_usuario(request.form, llave_admin)
            except ErrorCriptografia as error:
                flash(str(error), "error")
                return redirect(url_for("usuario"))
            descargas = preparar_descargas(paquete)
            flash("Certificado de usuario emitido y firmado por la autoridad.", "exito")
            return resultado_con_llaves(
                titulo="Tu material de firma digital",
                subtitulo="Tus tres archivos están listos para descargar.",
                descargas=descargas,
                advertencia=(
                    "Si regeneras tu llave, las firmas realizadas con el par anterior "
                    "dejarán de verificarse. Conserva este par para firmar solicitudes."
                ),
                volver=url_for("usuario"),
            )
        return render_template(
            "usuario.html",
            administrador=repositorio.obtener_administrador(),
            usuarios=repositorio.listar_usuarios(),
        )

    @app.route("/solicitud", methods=["GET", "POST"])
    def solicitud():
        if request.method == "POST":
            try:
                validar_solicitud(request.form)
                llave_privada = leer_archivo("llave_privada", "llave privada")
                certificado = leer_archivo("certificado", "certificado")
                resultado = servicio.crear_solicitud(
                    request.form, llave_privada, certificado
                )
            except ErrorCriptografia as error:
                flash(str(error), "error")
                return redirect(url_for("solicitud"))
            flash(
                "Solicitud firmada y almacenada. Puedes verla en la revisión.",
                "exito",
            )
            return render_template(
                "solicitud_exitosa.html",
                solicitud=resultado,
                firma=resultado["firma_hex"],
                cadena=resultado["cadena_original"],
            )
        return render_template("solicitud.html")

    @app.route("/revision")
    def revision():
        admin = repositorio.obtener_administrador()
        resultados = servicio.verificar_solicitudes()
        huella_admin = None
        if admin:
            huella_admin = hashlib.sha512(
                admin["certificado"].encode("utf-8")
            ).hexdigest()
        return render_template(
            "revision.html",
            resultados=resultados,
            administrador=admin,
            huella_admin=huella_admin,
        )

    return app


if __name__ == "__main__":
    crear_app().run(host="127.0.0.1", port=5000, debug=True)
