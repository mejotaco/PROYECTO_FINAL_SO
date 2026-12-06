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
    send_file,
    url_for,
)

from pki.errores import ErrorCriptografia
from pki.repositorio import Repositorio
from pki.servicios import (
    CIUDAD_PKI,
    ESTADO_PKI,
    ORGANIZACION_PKI,
    PAIS_PKI,
    ServicioPKI,
)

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
        ]
        if "solicitud" in paquete:
            archivos.append(
                (
                    f"{base}_solicitud_firma.pem",
                    paquete["solicitud"],
                    "Solicitud de certificado (CSR)",
                )
            )
        else:
            archivos.append(
                (
                    f"{base}_certificado.pem",
                    paquete["certificado"],
                    "Certificado X.509",
                )
            )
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

    def respuesta_sin_cache(
        plantilla: str, **contexto: Any
    ) -> tuple[str, dict[str, str]]:
        return render_template(plantilla, **contexto), {
            "Cache-Control": "no-store, no-cache, max-age=0",
            "Pragma": "no-cache",
            "Expires": "0",
        }

    def resultado_con_llaves(**contexto: Any) -> tuple[str, dict[str, str]]:
        return respuesta_sin_cache("resultado.html", **contexto)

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
            "administrador.html",
            administrador=repositorio.obtener_administrador(),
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
                paquete = servicio.crear_solicitud_certificado(request.form)
            except ErrorCriptografia as error:
                flash(str(error), "error")
                return redirect(url_for("usuario"))
            return respuesta_sin_cache(
                "solicitud_registrada.html",
                solicitud_id=paquete["id"],
                codigo_seguimiento=paquete["codigo_seguimiento"],
            )
        return render_template(
            "usuario.html",
            administrador=repositorio.obtener_administrador(),
            usuarios=repositorio.listar_usuarios(),
            organizacion_pki=ORGANIZACION_PKI,
            pais_pki=PAIS_PKI,
            estado_pki=ESTADO_PKI,
            ciudad_pki=CIUDAD_PKI,
        )

    @app.route("/usuario/seguimiento", methods=["GET", "POST"])
    def consultar_estado_certificado():
        if request.method == "GET":
            return render_template("estado_certificado.html")
        try:
            solicitud_id = int(request.form.get("solicitud_id", ""))
            codigo = request.form.get("codigo_seguimiento", "").strip()
            solicitud_estado = servicio.consultar_solicitud_certificado(
                solicitud_id, codigo
            )
        except ErrorCriptografia as error:
            return respuesta_sin_cache(
                "estado_certificado.html",
                error=str(error),
                folio=request.form.get("solicitud_id", ""),
                codigo=request.form.get("codigo_seguimiento", ""),
            )
        except ValueError:
            return respuesta_sin_cache(
                "estado_certificado.html",
                error="El folio debe ser un número válido.",
                folio=request.form.get("solicitud_id", ""),
                codigo=request.form.get("codigo_seguimiento", ""),
            )
        return respuesta_sin_cache(
            "estado_certificado.html",
            solicitud=solicitud_estado,
            folio=solicitud_id,
            codigo=codigo,
        )

    @app.route("/usuario/certificado", methods=["POST"])
    def descargar_certificado():
        try:
            solicitud_id = int(request.form.get("solicitud_id", ""))
            codigo = request.form.get("codigo_seguimiento", "").strip()
            solicitud_estado = servicio.consultar_solicitud_certificado(
                solicitud_id, codigo
            )
        except ErrorCriptografia as error:
            flash(str(error), "error")
            return redirect(url_for("consultar_estado_certificado"))
        except ValueError:
            flash("El folio del certificado no es válido.", "error")
            return redirect(url_for("consultar_estado_certificado"))
        certificado = solicitud_estado.get("certificado_emitido")
        if solicitud_estado["estado_solicitud"] != "autorizada" or not certificado:
            flash("El certificado todavía no está autorizado.", "error")
            return redirect(url_for("consultar_estado_certificado"))
        nombre = f"certificado_solicitud_{solicitud_id}.pem"
        respuesta = send_file(
            io.BytesIO(certificado.encode("utf-8")),
            mimetype="application/x-pem-file",
            as_attachment=True,
            download_name=nombre,
            max_age=0,
        )
        respuesta.headers["Cache-Control"] = "no-store, no-cache, max-age=0"
        respuesta.headers["Pragma"] = "no-cache"
        return respuesta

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
                "Solicitud firmada y enviada correctamente.",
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

    @app.route("/administrador/certificados", methods=["GET", "POST"])
    def autorizar_certificado():
        if request.method == "GET":
            return render_template(
                "autorizacion_certificados.html",
                administrador=repositorio.obtener_administrador(),
                solicitudes_pendientes=repositorio.listar_solicitudes_certificado_pendientes(),
            )
        try:
            solicitud_id = int(request.form.get("solicitud_id", ""))
            accion = request.form.get("accion", "autorizar")
            if accion == "rechazar":
                servicio.rechazar_solicitud_certificado(
                    solicitud_id, request.form.get("motivo_rechazo", "")
                )
                flash("Solicitud rechazada.", "exito")
                return redirect(url_for("autorizar_certificado"))
            if accion != "autorizar":
                raise ValueError("La acción indicada no es válida.")
            llave_admin = leer_archivo("llave_admin", "llave privada del administrador")
            servicio.autorizar_solicitud_certificado(solicitud_id, llave_admin)
        except ErrorCriptografia as error:
            flash(str(error), "error")
            return redirect(url_for("autorizar_certificado"))
        except ValueError:
            flash("La solicitud de certificado indicada no es válida.", "error")
            return redirect(url_for("autorizar_certificado"))
        flash("Certificado autorizado y emitido correctamente.", "exito")
        return redirect(url_for("autorizar_certificado"))

    return app


if __name__ == "__main__":
    crear_app().run(host="127.0.0.1", port=5000, debug=True)
