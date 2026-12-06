"""Genera docs/REPORTE.pdf a partir del contenido del proyecto."""

from __future__ import annotations

from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    Image,
    PageBreak,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

BASE = Path(__file__).resolve().parent
SALIDA = BASE / "REPORTE.pdf"
DIAGRAMA = BASE / "diagrama_eer.png"

AZUL = colors.HexColor("#1f4e8c")
AZUL_CLARO = colors.HexColor("#eef3fb")
GRIS = colors.HexColor("#5b6880")
BORDE = colors.HexColor("#c9d5e6")

estilos = getSampleStyleSheet()
estilos.add(
    ParagraphStyle(
        "TituloPortada", parent=estilos["Title"], fontSize=25, leading=30,
        textColor=AZUL, spaceAfter=10,
    )
)
estilos.add(
    ParagraphStyle(
        "Subtitulo", parent=estilos["Normal"], fontSize=13, leading=18,
        textColor=GRIS, alignment=TA_CENTER, spaceAfter=18,
    )
)
estilos.add(
    ParagraphStyle(
        "H1", parent=estilos["Heading1"], fontSize=15, leading=19,
        textColor=AZUL, spaceBefore=14, spaceAfter=7,
    )
)
estilos.add(
    ParagraphStyle(
        "H2", parent=estilos["Heading2"], fontSize=11.5, leading=15,
        textColor=AZUL, spaceBefore=9, spaceAfter=4,
    )
)
estilos.add(
    ParagraphStyle(
        "Cuerpo", parent=estilos["BodyText"], fontSize=9.5, leading=14,
        alignment=TA_JUSTIFY, spaceAfter=6,
    )
)
estilos.add(
    ParagraphStyle(
        "Viñeta", parent=estilos["Cuerpo"], leftIndent=14, bulletIndent=4,
        spaceAfter=3,
    )
)
estilos.add(
    ParagraphStyle(
        "Codigo", parent=estilos["Code"], fontSize=7.8, leading=10.5,
        backColor=colors.HexColor("#f2f5fa"), borderPadding=6,
        textColor=colors.HexColor("#16233b"),
    )
)
estilos.add(
    ParagraphStyle(
        "PieTabla", parent=estilos["Cuerpo"], fontSize=8, textColor=GRIS,
    )
)


def par(texto: str, estilo: str = "Cuerpo") -> Paragraph:
    return Paragraph(texto, estilos[estilo])


def viñeta(texto: str) -> Paragraph:
    return Paragraph(texto, estilos["Viñeta"], bulletText="•")


def tabla(cabecera: list[str], filas: list[list[str]], anchos: list[float]) -> Table:
    datos = [[par(c, "Cuerpo") for c in cabecera]]
    datos += [[par(str(c), "Cuerpo") for c in fila] for fila in filas]
    t = Table(datos, colWidths=anchos, repeatRows=1, hAlign="LEFT")
    t.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), AZUL),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, AZUL_CLARO]),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return t


def cabecera_pagina(canvas, documento):
    canvas.saveState()
    ancho, alto = A4
    canvas.setFillColor(AZUL)
    canvas.rect(0, alto - 14 * mm, ancho, 14 * mm, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 8.5)
    canvas.drawString(18 * mm, alto - 9.5 * mm, "SISTEMAS OPERATIVOS · TEMA VI · TRABAJO FINAL")
    canvas.drawRightString(ancho - 18 * mm, alto - 9.5 * mm, "PKI INTERNA Y FIRMAS DIGITALES")
    canvas.setFillColor(GRIS)
    canvas.setFont("Helvetica", 8)
    canvas.drawString(18 * mm, 10 * mm, "Reporte de diseño e implementación")
    canvas.drawRightString(ancho - 18 * mm, 10 * mm, f"Página {documento.page}")
    canvas.restoreState()


def construir() -> None:
    historia: list = []

    # ---------------- Portada ----------------
    historia += [
        Spacer(1, 32 * mm),
        par("Trabajo Final: Implementación de llaves SSL y firmas digitales", "TituloPortada"),
        par("Sistema web de firma digital interna con autoridad certificadora propia", "Subtitulo"),
        Spacer(1, 10 * mm),
        tabla(
            ["Dato", "Valor"],
            [
                ["Curso", "Sistemas Operativos · Tema VI: Protección y Seguridad"],
                ["Tipo de entrega", "Por equipos · documento (PDF) y código"],
                ["Fecha de entrega", "Miércoles 9 de diciembre de 2026"],
                ["Valor", "100% de la calificación de Tema VI"],
                ["Lenguaje", "Python 3 · Flask · SQLite · cryptography"],
                ["Repositorio público", "https://github.com/mejotaco/PROYECTO_FINAL_SO.git"],
            ],
            [42 * mm, 128 * mm],
        ),
        Spacer(1, 12 * mm),
        par(
            "Este documento explica la lógica del sistema, las decisiones de diseño, la "
            "estructura de la base de datos y la estrategia para garantizar que ninguna "
            "llave privada sea almacenada, junto con el diagrama EER y las pruebas realizadas.",
            "Cuerpo",
        ),
        PageBreak(),
    ]

    # ---------------- 1. Introducción ----------------
    historia += [
        par("1. Introducción y alcance", "H1"),
        par(
            "Se implementó una aplicación web que reproduce, de forma completa, el esquema "
            "visto en clase con las clases <b>FirmaElectronica</b>, <b>FirmaElectronicaAdmin</b> "
            "y <b>FirmaElectronicaUser</b>. Un administrador actúa como autoridad certificadora "
            "interna: genera su certificado autofirmado (raíz) y firma los certificados de los "
            "usuarios. Los usuarios firman solicitudes de empleo con su llave privada y el "
            "administrador verifica, por separado, la firma del documento y la cadena de confianza.",
        ),
        par(
            "El alcance es exclusivamente interno: los certificados no son reconocidos por "
            "navegadores ni por autoridades públicas. Sirven para demostrar que un documento "
            "fue firmado por una persona concreta de la organización y que no fue alterado "
            "después. No existe inicio de sesión: cualquier visitante puede acceder a los cuatro paneles.",
        ),
        par("2. Arquitectura general", "H1"),
        par(
            "La aplicación sigue una arquitectura en capas con separación de responsabilidades:",
        ),
        viñeta("<b>Capa de dominio (pki/):</b> clases de firma, errores y repositorio."),
        viñeta("<b>Capa de servicios (pki/servicios.py):</b> casos de uso del sistema."),
        viñeta("<b>Capa web (app.py):</b> rutas Flask, validación de formularios y descargas."),
        viñeta("<b>Capa de presentación (templates/, static/):</b> HTML, CSS y realimentación visual."),
        viñeta("<b>Persistencia (database/):</b> SQLite con esquema declarado en schema.sql."),
        Spacer(1, 3 * mm),
        tabla(
            ["Clase", "Rol", "Responsabilidad principal"],
            [
                ["FirmaElectronica", "Abstracta (ABC)", "Llaves RSA, CSR, firma/verificación SHA-512, getters y setters"],
                ["FirmaElectronicaAdmin", "Hija", "Certificado autofirmado (raíz) y verificación de la raíz"],
                ["FirmaElectronicaUser", "Hija", "Certificado firmado por la autoridad y verificación de la cadena"],
                ["ServicioPKI", "Servicio", "Generación de material, firmas de solicitudes y verificaciones"],
                ["Repositorio", "Datos", "Consultas parametrizadas a SQLite; nunca guarda llaves privadas"],
            ],
            [42 * mm, 30 * mm, 98 * mm],
        ),
        Spacer(1, 3 * mm),
        par(
            "La herencia es real: las dos clases hijas extienden la clase abstracta e "
            "implementan <font face='Courier'>emitir_certificado()</font> de manera distinta. "
            "Todo el sistema trabaja con <b>instancias</b> de esas clases (por ejemplo, "
            "<font face='Courier'>admin = FirmaElectronicaAdmin(...)</font>), no con funciones "
            "sueltas ni métodos estáticos. Los atributos son privados y se accede a ellos "
            "mediante propiedades con validación (correo, nombre, vigencia, país).",
            "Cuerpo",
        ),
    ]

    # ---------------- 3. Parámetros y flujo ----------------
    historia += [
        par("3. Parámetros criptográficos y flujo PKI", "H1"),
        tabla(
            ["Parámetro", "Valor", "Uso"],
            [
                ["digest_alg", "sha512", "Resumen al generar llaves, CSR, certificados y firmas"],
                ["private_key_bits", "2048", "Tamaño de la llave RSA (1024 se considera inseguro)"],
                ["private_key_type", "RSA", "Algoritmo asimétrico del par de llaves"],
                ["countryName", "MX", "País del nombre distinguido (DN)"],
                ["stateOrProvinceName", "Chiapas", "Estado del DN"],
                ["localityName", "Tuxtla Gutierrez", "Ciudad del DN"],
                ["organizationName", "Instituto Tecnológico de Tuxtla Gutiérrez", "Organización del DN"],
                ["organizationalUnitName", "Unidad del titular", "Departamento del DN"],
                ["commonName / emailAddress", "Nombre y correo del titular", "Identidad del certificado"],
                ["Vigencia", "1825 días (5 años)", "Periodo de validez X.509"],
            ],
            [46 * mm, 52 * mm, 72 * mm],
        ),
        Spacer(1, 3 * mm),
        par("3.1 Generación de la autoridad (panel de administrador)", "H2"),
        par(
            "El formulario recoge el nombre, correo y unidad del titular; la organización y "
            "ubicación (MX, Chiapas y Tuxtla Gutierrez) se fijan conforme a la guía. El sistema genera la llave privada "
            "RSA-2048, deriva la llave pública, construye el CSR con esos datos y firma el CSR "
            "consigo mismo. Resultado: certificado autofirmado con <i>BasicConstraints(ca=True)</i> "
            "y <i>keyCertSign</i>. Los tres archivos (privada, pública y certificado) se empaquetan "
            "en un ZIP que se descarga automáticamente; el certificado se guarda en la base de datos.",
        ),
        par("3.2 Generación del usuario (panel de usuario)", "H2"),
        par(
            "El sistema comprueba primero que exista autoridad; si no, muestra un mensaje claro "
            "y bloquea la operación. Como la llave privada del administrador no está almacenada, "
            "se solicita temporalmente su archivo PEM en este paso: se carga en memoria, se usa "
            "para firmar el CSR del usuario y se descarta al terminar la petición. El certificado "
            "resultante muestra al administrador como emisor y al usuario como sujeto, con "
            "<i>BasicConstraints(ca=False)</i>. El usuario recibe también sus tres archivos.",
        ),
        par("3.3 Firma de la solicitud de empleo", "H2"),
        par(
            "El usuario completa el formulario y vuelve a subir su llave privada (el servidor no "
            "la conservó) junto con su certificado. El sistema construye una cadena original "
            "canónica, verifica que la llave corresponda al certificado y que el nombre y correo "
            "coincidan con la identidad del certificado antes de calcular la firma:",
        ),
        Preformatted(
            "SOLICITUD_DE_EMPLEO|nombre=...|correo=...|puesto=...|experiencia=...|fecha=...\n"
            "firma = privada.sign(cadena_original.encode('utf-8'),\n"
            "                     padding.PKCS1v15(), hashes.SHA512())\n"
            "firma_hex = firma.hex()   # 512 caracteres para una llave de 2048 bits",
            estilos["Codigo"],
        ),
        par(
            "Se guardan en la base de datos los datos de la solicitud, la cadena original, la "
            "firma hexadecimal, el identificador del usuario y el certificado que acompañó la petición.",
        ),
        par("3.4 Verificación (panel de revisión)", "H2"),
        par(
            "Para cada solicitud se responden <b>dos preguntas independientes</b> y se muestran ambas:",
        ),
        viñeta(
            "<b>¿La firma es válida?</b> Se extrae la llave pública del certificado adjunto y se "
            "verifica la cadena original contra la firma hexadecimal con SHA-512."
        ),
        viñeta(
            "<b>¿El certificado fue emitido por la autoridad?</b> Se comprueba que la raíz sea "
            "válida contra sí misma, que la firma del certificado del usuario verifique con la "
            "llave pública del administrador (y que el emisor coincida), y que ambas fechas "
            "estén dentro de la vigencia. Solo si los tres chequeos pasan se confía en la identidad."
        ),
        par(
            "Mantener ambas verificaciones separadas es importante: regenerar la autoridad no "
            "cambia la firma matemática de una solicitud antigua, pero sí rompe la cadena de "
            "confianza. La interfaz muestra las dos conclusiones con colores y etiquetas distintas.",
        ),
    ]

    # ---------------- 4. Llaves privadas ----------------
    historia += [
        PageBreak(),
        par("4. Decisión clave: llaves privadas nunca almacenadas", "H1"),
        par(
            "El requisito más delicado del trabajo se resolvió con una regla estricta: en ninguna "
            "tabla, archivo, sesión ni caché del servidor existe una llave privada. Las llaves se "
            "generan en memoria, se entregan al navegador dentro de la respuesta HTTP y se "
            "descartan al terminar la petición. Esa respuesta usa <font face='Courier'>Cache-Control: no-store</font> "
            "para impedir que se almacene en cachés HTTP. Solo los certificados (información pública) se "
            "persisten como texto PEM para servir de ancla de confianza.",
        ),
        viñeta(
            "<b>Entrega de archivos:</b> la página de resultado incrusta los tres PEM como URLs "
            "<font face='Courier'>data:</font> y dispara la descarga de un ZIP mediante JavaScript. "
            "Así no hay que guardar la llave en el servidor ni en la sesión entre peticiones."
        ),
        viñeta(
            "<b>Firma de usuarios:</b> la autoridad debe firmar el CSR, pero su llave privada no "
            "está guardada. Por eso se pide el archivo PEM de la llave del administrador en ese "
            "momento; se usa solo en memoria y se verifica que corresponda al certificado guardado."
        ),
        viñeta(
            "<b>Regeneración de la autoridad:</b> antes de enviar el formulario aparece una "
            "confirmación que advierte que se invalidan todos los certificados de usuario y sus "
            "firmas. El contador de versión de la autoridad permite identificar la raíz vigente."
        ),
        viñeta(
            "<b>Regeneración del usuario:</b> se advierte que las firmas hechas con el par anterior "
            "dejarán de verificarse; se conserva el historial de versiones por correo electrónico."
        ),
        par(
            "Las pruebas automáticas confirman que el contenido de la llave privada y el marcador "
            "<font face='Courier'>BEGIN PRIVATE KEY</font> no aparecen en el archivo de la base de datos.",
        ),
    ]

    # ---------------- 5. Base de datos ----------------
    historia += [
        par("5. Base de datos y diagrama EER", "H1"),
        par(
            "Se diseñó una base SQLite con cuatro entidades. El script completo "
            "(<font face='Courier'>database/schema.sql</font>) declara llaves primarias, la llave "
            "foránea, restricciones e índices; se ejecuta automáticamente al iniciar la aplicación.",
        ),
        tabla(
            ["Entidad", "Campos relevantes", "Restricciones"],
            [
                ["ADMINISTRADOR", "id, identidad, certificado, fechas, version", "id = 1; una sola fila; sin llave privada"],
                ["USUARIO", "id, identidad, certificado, fechas, version", "PK autoincremental; índice por correo"],
                ["SOLICITUD_CERTIFICADO", "id, identidad, csr, estado, usuario_id, seguimiento", "FK opcional a USUARIO; seguimiento con hash y datos de rechazo"],
                ["SOLICITUD", "id, usuario_id, datos, cadena_original, firma_hex, certificado_usuario", "FK a USUARIO con ON DELETE RESTRICT; índices por usuario y fecha"],
            ],
            [34 * mm, 70 * mm, 66 * mm],
        ),
        Spacer(1, 4 * mm),
        par("Diagrama entidad-relación extendido:", "H2"),
        Image(str(DIAGRAMA), width=170 * mm, height=170 * mm * 768 / 2031),
        par(
            "La relación ADMINISTRADOR–USUARIO es lógica (un usuario guarda el certificado que la "
            "autoridad firmó en su momento); la relación USUARIO–SOLICITUD se implementa con "
            "<font face='Courier'>solicitud.usuario_id</font>. El diagrama en formato Mermaid está "
            "en <font face='Courier'>docs/diagrama_eer.md</font> y el código Graphviz en "
            "<font face='Courier'>docs/diagrama_eer.dot</font>.",
            "PieTabla",
        ),
    ]

    # ---------------- 6. UX ----------------
    historia += [
        par("6. Diseño de interfaz y experiencia de usuario", "H1"),
        par(
            "La navegación está organizada como un recorrido numerado de cuatro pasos "
            "(autoridad → usuario → solicitud → revisión), con una tarjeta de estado en el inicio "
            "que indica si la autoridad ya existe y cuántos usuarios y solicitudes hay. Cada "
            "formulario explica para qué se pide cada dato y qué archivo debe subirse.",
        ),
        viñeta("Mensajes de error concretos: por ejemplo, 'todavía no existe un certificado de administrador' o 'la llave privada no corresponde al certificado'."),
        viñeta("Confirmación JavaScript antes de regenerar, con texto explícito sobre la invalidación de la cadena."),
        viñeta("Retroalimentación visual: el botón cambia a 'Procesando…' y se desactiva mientras se generan las llaves."),
        viñeta("Descarga automática del ZIP más enlaces individuales por si el navegador bloquea descargas múltiples."),
        viñeta("En la revisión, cada solicitud muestra dos veredictos claramente diferenciados y paneles desplegables con los tres chequeos de la cadena, el emisor, el sujeto y la huella del certificado."),
        viñeta("Diseño adaptable (CSS responsive), paleta sobria, etiquetas de estado y tablas legibles."),
    ]

    # ---------------- 7. Pruebas ----------------
    historia += [
        par("7. Pruebas y verificación", "H1"),
        par(
            "Se escribieron 23 pruebas con pytest que se ejecutan con "
            "<font face='Courier'>python -m pytest -q</font> (resultado: 23 passed). Cubren:",
        ),
        viñeta("Herencia real, imposibilidad de instanciar la clase abstracta, getters/setters y validaciones."),
        viñeta("Generación RSA-2048, certificado autofirmado, vigencia exacta de 1825 días y valores DN fijados por la guía."),
        viñeta("Firma y verificación SHA-512; alteración del documento o de la firma; hexadecimal inválido."),
        viñeta("Firma hexadecimal alterada en cualquier posición, vigencia fuera de rango y rechazo de una autoridad inválida o vencida."),
        viñeta("Cadena de confianza correcta y fallo al regenerar la autoridad; firma antigua sigue siendo matemáticamente válida."),
        viñeta("Fallo controlado sin autoridad, llave de administrador incorrecta y llave de usuario incorrecta."),
        viñeta("Flujo HTTP completo: descarga de tres archivos con respuestas no-cache, ausencia de llaves privadas en la BD, y rechazo de solicitudes cuya identidad no coincide con el certificado."),
        par("8. Ejecución del sistema", "H1"),
        Preformatted(
            "pip install -r requirements.txt\n"
            "python app.py                 # http://127.0.0.1:5000\n"
            "python -m pytest -q           # 23 pruebas\n"
            "dot -Tsvg docs/diagrama_eer.dot -o docs/diagrama_eer.svg",
            estilos["Codigo"],
        ),
        par(
            "La base de datos se crea sola la primera vez. Para reiniciar el sistema basta con "
            "borrar <font face='Courier'>database/pki.sqlite</font>. La clave de sesión puede "
            "definirse con la variable de entorno <font face='Courier'>SECRET_KEY</font>.",
        ),
        par("9. Conclusiones", "H1"),
        par(
            "El sistema cumple los cinco bloques funcionales exigidos, usa programación orientada "
            "a objetos con herencia y encapsulamiento reales, mantiene las llaves privadas fuera "
            "del sistema, separa la verificación de la firma de la verificación de la cadena de "
            "confianza e incluye base de datos, diagrama EER, script SQL, reporte y pruebas. "
            "La interfaz guía al usuario durante todo el flujo y explica las consecuencias de "
            "regenerar cualquier llave, que es el punto más delicado de una PKI de un solo nivel.",
        ),
        par(
            "<b>Entregables incluidos:</b> código fuente, <font face='Courier'>REPORTE.pdf</font>, "
            "<font face='Courier'>docs/diagrama_eer.{dot,svg,png,md}</font>, "
            "<font face='Courier'>database/schema.sql</font> y "
            "<font face='Courier'>tests/</font>. El enlace público al repositorio "
            "aparece en la portada y debe mantenerse accesible al subir el documento a Teams.",
            "Cuerpo",
        ),
    ]

    documento = SimpleDocTemplate(
        str(SALIDA),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=22 * mm,
        bottomMargin=18 * mm,
        title="Reporte de diseño - PKI interna y firmas digitales",
        author="Sistemas Operativos - Tema VI",
    )
    documento.build(historia, onFirstPage=cabecera_pagina, onLaterPages=cabecera_pagina)
    print(f"Generado: {SALIDA} ({SALIDA.stat().st_size} bytes)")


if __name__ == "__main__":
    construir()
