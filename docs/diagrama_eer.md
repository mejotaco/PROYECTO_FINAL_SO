# Diagrama EER de la base de datos

```mermaid
erDiagram
    ADMINISTRADOR ||--o{ USUARIO : "emite / firma certificados (relación lógica)"
    USUARIO ||--o{ SOLICITUD : "presenta solicitudes firmadas (FK usuario_id)"

    ADMINISTRADOR {
        int id PK "CHECK (id = 1)"
        string nombre
        string organizacion
        string correo
        string pais
        string estado
        string ciudad
        string unidad
        string certificado "PEM público"
        string fecha_emision
        string fecha_vencimiento
        int version
        string actualizado_en
    }

    USUARIO {
        int id PK "AUTOINCREMENT"
        string nombre
        string organizacion
        string correo
        string pais
        string estado
        string ciudad
        string unidad
        string certificado "PEM público"
        string fecha_emision
        string fecha_vencimiento
        int version
        string creado_en
    }

    SOLICITUD {
        int id PK "AUTOINCREMENT"
        int usuario_id FK
        string nombre_solicitante
        string correo_solicitante
        string puesto
        string experiencia
        string cadena_original
        string firma_hex "SHA-512 en hexadecimal"
        string certificado_usuario "PEM público"
        string creado_en
    }
```

## Notas de diseño

- `ADMINISTRADOR` es una Entidad de tipo díada única (fila `id = 1`), la raíz de la cadena de confianza.
- La relación `ADMINISTRADOR–USUARIO` es lógica, no una llave foránea: un usuario conserva el certificado firmado por la autoridad vigente en el momento de su emisión; al regenerar la autoridad, los certificados antiguos dejan de ser confiables sin borrar el historial.
- `USUARIO–SOLICITUD` es `1:N` y se implementa con `solicitud.usuario_id` como llave foránea con `ON DELETE RESTRICT`.
- **Ninguna entidad tiene un campo de llave privada.** Solo se almacena material público (certificados X.509).
- Para regenerar los archivos: `dot -Tsvg docs/diagrama_eer.dot -o docs/diagrama_eer.svg` y `dot -Tpng docs/diagrama_eer.dot -o docs/diagrama_eer.png`.
