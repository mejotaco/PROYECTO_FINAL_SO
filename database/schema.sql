-- Esquema de la base de datos PKI interna (SQLite).
-- Solo se almacenan certificados (informacion publica); NINGUNA llave privada.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS administrador (
    id                INTEGER PRIMARY KEY CHECK (id = 1),
    nombre            TEXT    NOT NULL,
    organizacion      TEXT    NOT NULL,
    correo            TEXT    NOT NULL,
    pais              TEXT    NOT NULL DEFAULT 'MX',
    estado            TEXT    NOT NULL DEFAULT 'Chiapas',
    ciudad            TEXT    NOT NULL DEFAULT 'Tuxtla Gutierrez',
    unidad            TEXT    NOT NULL DEFAULT '',
    certificado       TEXT    NOT NULL,
    fecha_emision     TEXT    NOT NULL,
    fecha_vencimiento TEXT    NOT NULL,
    version           INTEGER NOT NULL DEFAULT 1,
    actualizado_en    TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS usuario (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    nombre            TEXT    NOT NULL,
    organizacion      TEXT    NOT NULL,
    correo            TEXT    NOT NULL,
    pais              TEXT    NOT NULL DEFAULT 'MX',
    estado            TEXT    NOT NULL DEFAULT 'Chiapas',
    ciudad            TEXT    NOT NULL DEFAULT 'Tuxtla Gutierrez',
    unidad            TEXT    NOT NULL DEFAULT '',
    certificado       TEXT    NOT NULL,
    fecha_emision     TEXT    NOT NULL,
    fecha_vencimiento TEXT    NOT NULL,
    version           INTEGER NOT NULL DEFAULT 1,
    creado_en         TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS solicitud (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id           INTEGER NOT NULL,
    nombre_solicitante   TEXT    NOT NULL,
    correo_solicitante   TEXT    NOT NULL,
    puesto               TEXT    NOT NULL,
    experiencia          TEXT    NOT NULL DEFAULT '',
    cadena_original      TEXT    NOT NULL,
    firma_hex            TEXT    NOT NULL,
    certificado_usuario  TEXT    NOT NULL,
    creado_en            TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (usuario_id) REFERENCES usuario (id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_usuario_correo ON usuario (correo);
CREATE INDEX IF NOT EXISTS idx_solicitud_usuario ON solicitud (usuario_id);
CREATE INDEX IF NOT EXISTS idx_solicitud_creado ON solicitud (creado_en DESC);
