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

1. **Inicio:** elige entrar al panel de administración o al de clientes.
2. **Administrador:** genera su llave privada, pública y certificado autofirmado.
   Descarga los tres archivos. El certificado queda en la BD; la llave privada no.
3. **Cliente:** llena los datos. El navegador genera el par de llaves y el CSR; la
   llave privada se conserva localmente y solo el CSR llega al servidor. El cliente
   recibe un folio y código de seguimiento.
4. **Administración:** revisa los datos y el CSR. Al aprobar, firma y emite el
   certificado en la misma acción con la llave privada de la autoridad (usada solo
   en memoria), o rechaza la solicitud indicando el motivo.
5. **Cliente:** consulta el estado con el folio y el código. Solo después de que la
   firma fue confirmada puede descargar desde el mismo navegador su llave privada,
   llave pública y certificado.
6. **Solicitud de empleo:** el cliente sube su llave privada y certificado autorizado;
   el sistema guarda la cadena original y la firma SHA-512 en hexadecimal.
7. **Revisión:** para cada solicitud se muestran por separado la validez de la firma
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

Ninguna llave privada se almacena en servidor, BD, sesión ni caché: la llave del
cliente se genera en memoria y se entrega en la respuesta HTTP; la del administrador
se sube temporalmente al autorizar el CSR. Las respuestas con material de llaves
indican `Cache-Control: no-store`. La llave privada del cliente se genera y se
conserva en IndexedDB del navegador; nunca se envía al servidor. El cliente debe
conservar los datos del mismo navegador hasta que se firme el CSR, porque el servidor
no puede recuperar esa llave. El código de seguimiento se almacena en la BD como
hash y se requiere junto con el folio para consultar o descargar. Los certificados
y CSR se guardan por contener información pública. Para firmar una solicitud, el
nombre y el correo deben coincidir con los del certificado autorizado.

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
