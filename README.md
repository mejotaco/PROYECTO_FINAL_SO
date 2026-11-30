# Aplicación web PKI interna y firmas digitales

Trabajo final de Sistemas Operativos (Tema VI). Implementa en Python/Flask el esquema
de firma digital interno visto en clase con `FirmaElectronica`,
`FirmaElectronicaAdmin` y `FirmaElectronicaUser`: un administrador es la autoridad
certificadora y firma los certificados de los usuarios.

## Requisitos

- Python 3.10+
- Dependencias: `pip install -r requirements.txt`
- Opcional: Graphviz (`dot`) para regenerar el diagrama EER.

## Ejecución

```bash
pip install -r requirements.txt
python app.py
```

Abrir <http://127.0.0.1:5000>. La base SQLite se crea automáticamente en
`database/pki.sqlite` la primera vez. Para empezar de cero, borrar ese archivo.

## Flujo de uso

1. **Administrador:** genera su llave privada, pública y certificado autofirmado.
   Descarga los tres archivos. El certificado queda en la BD; la llave privada no.
2. **Usuario:** genera su par de llaves y sube la llave privada del administrador
   (solo en memoria) para que firme su certificado. Descarga sus tres archivos.
3. **Solicitud de empleo:** el usuario vuelve a subir su llave privada y su
   certificado; el sistema guarda la solicitud, la cadena original y la firma SHA-512 en hexadecimal.
4. **Revisión:** para cada solicitud se muestran por separado la validez de la firma
   y la validez de la cadena de confianza (raíz, emisor y vigencia).

## Parámetros criptográficos

RSA 2048 bits · SHA-512 · vigencia 1825 días (5 años) · DN con MX / Chiapas /
Tuxtla Gutierrez / Instituto Tecnológico de Tuxtla Gutiérrez.

## Estructura

```
app.py                  Rutas Flask y descargas
pki/
  firma_electronica.py  Clase abstracta (llaves, CSR, firma, verificación, getters/setters)
  firma_admin.py        Hija: certificado autofirmado de la raíz
  firma_user.py         Hija: certificado firmado por la autoridad + verificación de cadena
  servicios.py          Casos de uso
  repositorio.py        Acceso a SQLite
  errores.py            Errores con mensajes claros
database/schema.sql     Script SQL de creación
templates/, static/     Interfaz web
docs/REPORTE.pdf        Reporte entregable
docs/diagrama_eer.*     Diagrama EER (DOT, SVG, PNG y Mermaid)
tests/                  Pruebas pytest
```

## Seguridad

Ninguna llave privada se almacena en servidor, BD, sesión ni caché: se genera en
memoria, se entrega al navegador dentro de la respuesta HTTP y se descarta.
Los certificados sí se guardan por ser información pública.

## Pruebas

```bash
python -m pytest -q        # 12 pruebas
```

## Diagrama EER

```bash
dot -Tsvg docs/diagrama_eer.dot -o docs/diagrama_eer.svg
dot -Tpng docs/diagrama_eer.dot -o docs/diagrama_eer.png
```

También hay una versión Mermaid en `docs/diagrama_eer.md`.

## Repositorio público

https://github.com/mejotaco/PROYECTO_FINAL_SO.git

El enlace también está en la portada de `docs/REPORTE.pdf` (regenerable con
`python docs/generar_reporte.py`).
