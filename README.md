# Aplicación web PKI interna y firmas digitales

Trabajo final de Sistemas Operativos (Tema VI). Implementa en Python/Flask el esquema
de firma digital interno visto en clase con `FirmaElectronica`,
`FirmaElectronicaAdmin` y `FirmaElectronicaUser`: un administrador es la autoridad
certificadora y firma los certificados de los usuarios.

## Requisitos

- Python 3.10+
- En Windows, se recomienda instalar Python para Windows desde <https://www.python.org/downloads/>.
- Opcional: Graphviz (`dot`) para regenerar el diagrama EER.

## Ejecución

### Windows (PowerShell o terminal de VS Code)

Abre una terminal en la carpeta del proyecto y ejecuta:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python app.py
```

Abre <http://127.0.0.1:5000> en el navegador. Para detener el servidor, presiona
`Ctrl+C` en la terminal.

Si el comando `py` no está disponible, usa `python -m venv .venv` en su lugar.
Comprueba que `python --version` muestre Python 3.10 o posterior instalado para
Windows; evita usar el intérprete de MSYS2/MinGW para este proyecto.

Si PowerShell impide activar el entorno, no hace falta cambiar la política de
ejecución: instala dependencias e inicia la aplicación invocando directamente el
Python del entorno:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe app.py
```

En VS Code también puedes seleccionar el entorno con `Ctrl+Shift+P` →
**Python: Select Interpreter** → `.venv`.

### macOS o Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python app.py
```

Abre <http://127.0.0.1:5000> en el navegador. Para detener el servidor, presiona
`Ctrl+C`.

La base SQLite se crea automáticamente en `database/pki.sqlite` la primera vez.
Para empezar de cero, detén la aplicación y borra ese archivo.

El directorio `.venv` es local al equipo y está excluido de Git; cada persona debe
crearlo en su propia copia del proyecto.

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
Los campos de país, estado, ciudad y organización se fijan a esos valores; nombre,
correo y unidad corresponden al titular.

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
La respuesta que la entrega indica `Cache-Control: no-store`. Los certificados sí
se guardan por ser información pública. Para firmar una solicitud, el nombre y el
correo deben coincidir con los del certificado.

## Pruebas

```bash
python -m pytest -q
```

Ejecuta esta orden dentro del entorno virtual activado para usar las dependencias
del proyecto.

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
