# Plan de commits del equipo

Plan de trabajo para repartir el proyecto entre Fredy, Sebas, Manu, Ernesto y Cesar. La carpeta `docs/` queda fuera de este reparto: no editarla ni incluirla en los commits. Tampoco agregar `database/pki.sqlite`, que es la base de datos local.

## Reglas para trabajar en equipo

1. Todos trabajarán sobre la misma rama y cada persona hará sus propios commits con su identidad Git real.
2. Antes de empezar, y antes de continuar después de que otra persona haya trabajado, ejecuten `git pull` para sincronizar la rama.
3. Al terminar cada bloque, usen `git add .` y hagan el commit con el mensaje indicado. Como ese comando agrega todos los cambios, no modifiquen `docs/` ni incluyan archivos ajenos al proyecto.
4. No hagan commits vacíos: cada commit debe incluir cambios reales de la parte asignada.
5. Integren por dependencias: primero la base criptográfica de Fredy y la persistencia de Sebas; después los servicios y rutas de Manu; luego las pantallas, coordinando entre sus responsables; al final, las pruebas de Cesar.
6. Ejecuten las pruebas del proyecto al terminar la integración.

Los comandos siguientes se ejecutan desde la raíz de `PROYECTO_FINAL_SO`.

## Fredy — criptografía y certificados

**Commit 1: lógica criptográfica compartida**

Archivos: `pki/errores.py`, `pki/firma_electronica.py`

```powershell
git commit -m "feat(pki): define la firma electronica base"
```

**Commit 2: certificados de autoridad y usuario**

Archivos: `pki/firma_admin.py`, `pki/firma_user.py`, `pki/__init__.py`

```powershell
git commit -m "feat(pki): implementa certificados de admin y usuario"
```

**Commit 3: pantalla de revisión de confianza**

Archivo: `templates/revision.html`

```powershell
git commit -m "feat(ui): muestra la verificacion de firmas y certificados"
```

## Sebas — esquema y persistencia SQLite

**Commit 1: esquema de datos**

Archivo: `database/schema.sql`

```powershell
git commit -m "feat(db): define el esquema de persistencia PKI"
```

**Commit 2: repositorio y consultas**

Archivo: `pki/repositorio.py`

```powershell
git commit -m "feat(db): implementa el repositorio SQLite"
```

**Commit 3: pantallas del ciclo de certificados de usuario**

Archivos: `templates/administrador.html`, `templates/autorizacion_certificados.html`, `templates/estado_certificado.html`

```powershell
git commit -m "feat(ui): agrega administracion y seguimiento de certificados"
```

## Manu — servicios y rutas Flask

**Commit 1: casos de uso del sistema**

Archivo: `pki/servicios.py`

```powershell
git commit -m "feat(pki): implementa los servicios del flujo PKI"
```

**Commit 2: integración HTTP**

Archivo: `app.py`

```powershell
git commit -m "feat(web): integra las rutas de la aplicacion Flask"
```

**Commit 3: pantallas del flujo de solicitud firmada**

Archivos: `templates/solicitud.html`, `templates/solicitud_exitosa.html`, `templates/resultado.html`, `templates/solicitud_registrada.html`

```powershell
git commit -m "feat(ui): completa el flujo de firma de solicitudes"
```

## Ernesto — interfaz web

**Commit 1: estructura visual compartida**

Archivos: `templates/base.html`, `templates/_form.html`, `templates/_icons.html`, `static/icons.svg`, `static/style.css`

```powershell
git commit -m "feat(ui): crea la estructura visual compartida"
```

**Commit 2: generación de solicitud de certificado en el navegador**

Archivos: `templates/usuario.html`, `static/pki-client.js`

```powershell
git commit -m "feat(ui): genera el CSR del usuario en el navegador"
```

## Cesar — configuración, documentación y pruebas

**Commit 1: dependencias y guía del proyecto**

Archivos: `requirements.txt`, `README.md`, `templates/indice.html`

```powershell
git commit -m "docs: actualiza la guia y la portada del proyecto"
```

**Commit 2: fixtures y pruebas de la capa PKI**

Archivos: `tests/__init__.py`, `tests/conftest.py`, `tests/test_pki.py`

```powershell
git commit -m "test(pki): cubre criptografia y servicios PKI"
```

**Commit 3: pruebas de integración web**

Archivo: `tests/test_app.py`

```powershell
git commit -m "test(web): cubre los flujos HTTP de la aplicacion"
```

## Cierre e integración

1. Cada persona espera a que el integrante anterior termine y sincroniza la rama compartida con `git pull` antes de comenzar su parte.
2. Respeten el orden de dependencias y coordinen las pantallas con quienes implementan el backend correspondiente.
3. Al finalizar, ejecuten las pruebas del proyecto y confirmen que no se hayan incluido archivos de `docs/` ni `database/pki.sqlite`.

## Estructura vacía adicional

La carpeta `estructura_proyecto_vacia/` contiene los directorios principales del proyecto, sin copiar archivos de la aplicación. Su único archivo es `.gitignore`. Git no versiona directorios vacíos; si se necesita conservar esta estructura después de clonar, cada integrante deberá crear esos directorios localmente.
