"""Acceso a datos. Una sola responsabilidad: persistir y consultar el PKI."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any


class Repositorio:
    """Repositorio SQLite con getters/setters y consultas parametrizadas."""

    def __init__(self, ruta_db: str | Path, ruta_schema: str | Path) -> None:
        self.ruta_db = ruta_db
        self.ruta_schema = ruta_schema

    @property
    def ruta_db(self) -> Path:
        return self._ruta_db

    @ruta_db.setter
    def ruta_db(self, valor: str | Path) -> None:
        self._ruta_db = Path(valor)

    @property
    def ruta_schema(self) -> Path:
        return self._ruta_schema

    @ruta_schema.setter
    def ruta_schema(self, valor: str | Path) -> None:
        self._ruta_schema = Path(valor)

    def inicializar(self) -> None:
        self._ruta_db.parent.mkdir(parents=True, exist_ok=True)
        with self._conectar() as conexion:
            conexion.executescript(self._ruta_schema.read_text(encoding="utf-8"))
            columnas = {
                fila["name"]
                for fila in conexion.execute(
                    "PRAGMA table_info(solicitud_certificado)"
                ).fetchall()
            }
            migraciones = {
                "token_hash": "TEXT",
                "rechazada_en": "TEXT",
                "motivo_rechazo": "TEXT",
                "datos_aprobados_en": "TEXT",
                "client_key_id": "TEXT",
            }
            for columna, tipo in migraciones.items():
                if columna not in columnas:
                    conexion.execute(
                        f"ALTER TABLE solicitud_certificado ADD COLUMN {columna} {tipo}"
                    )
            conexion.execute(
                """
                UPDATE solicitud_certificado
                SET datos_aprobados_en = creado_en
                WHERE datos_aprobados_en IS NULL AND csr <> ''
                  AND estado_solicitud = 'pendiente' AND rechazada_en IS NULL
                """
            )
            conexion.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_solicitud_client_key_id
                ON solicitud_certificado (client_key_id)
                WHERE client_key_id IS NOT NULL AND client_key_id <> ''
                """
            )

    def _conectar(self) -> sqlite3.Connection:
        conexion = sqlite3.connect(self._ruta_db)
        conexion.row_factory = sqlite3.Row
        conexion.execute("PRAGMA foreign_keys = ON")
        return conexion

    # -------------------------- administrador --------------------------
    def guardar_administrador(self, datos: dict[str, Any]) -> None:
        with self._conectar() as conexion:
            conexion.execute(
                """
                INSERT INTO administrador
                    (id, nombre, organizacion, correo, pais, estado, ciudad, unidad,
                     certificado, fecha_emision, fecha_vencimiento, version, actualizado_en)
                VALUES (1, :nombre, :organizacion, :correo, :pais, :estado, :ciudad,
                        :unidad, :certificado, :fecha_emision, :fecha_vencimiento, 1,
                        CURRENT_TIMESTAMP)
                ON CONFLICT(id) DO UPDATE SET
                    nombre=excluded.nombre,
                    organizacion=excluded.organizacion,
                    correo=excluded.correo,
                    pais=excluded.pais,
                    estado=excluded.estado,
                    ciudad=excluded.ciudad,
                    unidad=excluded.unidad,
                    certificado=excluded.certificado,
                    fecha_emision=excluded.fecha_emision,
                    fecha_vencimiento=excluded.fecha_vencimiento,
                    version=administrador.version + 1,
                    actualizado_en=CURRENT_TIMESTAMP
                """,
                datos,
            )

    def obtener_administrador(self) -> dict[str, Any] | None:
        with self._conectar() as conexion:
            fila = conexion.execute(
                "SELECT * FROM administrador WHERE id = 1"
            ).fetchone()
        return dict(fila) if fila else None

    # ----------------------------- usuarios -----------------------------
    def guardar_usuario(self, datos: dict[str, Any]) -> int:
        with self._conectar() as conexion:
            cursor = conexion.execute(
                """
                INSERT INTO usuario
                    (nombre, organizacion, correo, pais, estado, ciudad, unidad,
                     certificado, fecha_emision, fecha_vencimiento, version)
                VALUES (:nombre, :organizacion, :correo, :pais, :estado, :ciudad,
                        :unidad, :certificado, :fecha_emision, :fecha_vencimiento, :version)
                """,
                datos,
            )
            return int(cursor.lastrowid)

    def siguiente_version_usuario(self, correo: str) -> int:
        with self._conectar() as conexion:
            fila = conexion.execute(
                "SELECT MAX(version) AS v FROM usuario WHERE correo = ?", (correo,)
            ).fetchone()
        return int(fila["v"] or 0) + 1

    def obtener_usuario(self, usuario_id: int) -> dict[str, Any] | None:
        with self._conectar() as conexion:
            fila = conexion.execute(
                "SELECT * FROM usuario WHERE id = ?", (usuario_id,)
            ).fetchone()
        return dict(fila) if fila else None

    def listar_usuarios(self) -> list[dict[str, Any]]:
        with self._conectar() as conexion:
            filas = conexion.execute(
                "SELECT * FROM usuario ORDER BY creado_en DESC, id DESC"
            ).fetchall()
        return [dict(fila) for fila in filas]

    def guardar_solicitud_certificado(self, datos: dict[str, Any]) -> int:
        with self._conectar() as conexion:
            cursor = conexion.execute(
                """
                INSERT INTO solicitud_certificado
                    (nombre, organizacion, correo, pais, estado, ciudad, unidad,
                     csr, token_hash, client_key_id)
                VALUES (:nombre, :organizacion, :correo, :pais, :estado, :ciudad,
                        :unidad, :csr, :token_hash, :client_key_id)
                """,
                datos,
            )
            return int(cursor.lastrowid)

    def listar_solicitudes_certificado_pendientes(self) -> list[dict[str, Any]]:
        with self._conectar() as conexion:
            filas = conexion.execute(
                """
                SELECT * FROM solicitud_certificado
                WHERE estado_solicitud = 'pendiente' AND rechazada_en IS NULL
                ORDER BY creado_en ASC, id ASC
                """
            ).fetchall()
        return [dict(fila) for fila in filas]

    def obtener_solicitud_certificado(
        self, solicitud_id: int
    ) -> dict[str, Any] | None:
        with self._conectar() as conexion:
            fila = conexion.execute(
                """
                SELECT * FROM solicitud_certificado
                WHERE id = ? AND estado_solicitud = 'pendiente'
                  AND rechazada_en IS NULL
                """,
                (solicitud_id,),
            ).fetchone()
        return dict(fila) if fila else None

    def consultar_solicitud_certificado(
        self, solicitud_id: int, token_hash: str
    ) -> dict[str, Any] | None:
        with self._conectar() as conexion:
            fila = conexion.execute(
                """
                SELECT s.id, s.nombre, s.organizacion, s.correo, s.pais, s.estado,
                       s.ciudad, s.unidad, s.csr, s.client_key_id,
                       s.datos_aprobados_en,
                       s.estado_solicitud, s.rechazada_en, s.motivo_rechazo,
                       s.usuario_id, s.creado_en,
                       u.certificado AS certificado_emitido
                FROM solicitud_certificado AS s
                LEFT JOIN usuario AS u ON u.id = s.usuario_id
                WHERE s.id = ? AND s.token_hash = ?
                """,
                (solicitud_id, token_hash),
            ).fetchone()
        return dict(fila) if fila else None

    def rechazar_solicitud_certificado(
        self, solicitud_id: int, motivo: str
    ) -> None:
        with self._conectar() as conexion:
            cursor = conexion.execute(
                """
                UPDATE solicitud_certificado
                SET rechazada_en = CURRENT_TIMESTAMP, motivo_rechazo = ?
                WHERE id = ? AND estado_solicitud = 'pendiente'
                  AND rechazada_en IS NULL
                """,
                (motivo, solicitud_id),
            )
            if cursor.rowcount != 1:
                raise ValueError("La solicitud ya fue atendida o no existe.")

    def autorizar_solicitud_certificado(
        self, solicitud_id: int, datos_usuario: dict[str, Any]
    ) -> int:
        with self._conectar() as conexion:
            cursor = conexion.execute(
                """
                UPDATE solicitud_certificado
                SET estado_solicitud = 'autorizada',
                    datos_aprobados_en = COALESCE(datos_aprobados_en, CURRENT_TIMESTAMP)
                WHERE id = ? AND estado_solicitud = 'pendiente'
                  AND rechazada_en IS NULL AND csr <> ''
                """,
                (solicitud_id,),
            )
            if cursor.rowcount != 1:
                raise ValueError("La solicitud ya fue autorizada o no existe.")
            cursor = conexion.execute(
                """
                INSERT INTO usuario
                    (nombre, organizacion, correo, pais, estado, ciudad, unidad,
                     certificado, fecha_emision, fecha_vencimiento, version)
                VALUES (:nombre, :organizacion, :correo, :pais, :estado, :ciudad,
                        :unidad, :certificado, :fecha_emision, :fecha_vencimiento,
                        :version)
                """,
                datos_usuario,
            )
            usuario_id = int(cursor.lastrowid)
            conexion.execute(
                "UPDATE solicitud_certificado SET usuario_id = ? WHERE id = ?",
                (usuario_id, solicitud_id),
            )
            return usuario_id

    # --------------------------- solicitudes ----------------------------
    def guardar_solicitud(self, datos: dict[str, Any]) -> int:
        with self._conectar() as conexion:
            cursor = conexion.execute(
                """
                INSERT INTO solicitud
                    (usuario_id, nombre_solicitante, correo_solicitante, puesto,
                     experiencia, cadena_original, firma_hex, certificado_usuario)
                VALUES (:usuario_id, :nombre_solicitante, :correo_solicitante, :puesto,
                        :experiencia, :cadena_original, :firma_hex, :certificado_usuario)
                """,
                datos,
            )
            return int(cursor.lastrowid)

    def listar_solicitudes(self) -> list[dict[str, Any]]:
        with self._conectar() as conexion:
            filas = conexion.execute(
                """
                SELECT s.*, u.nombre AS usuario_nombre, u.correo AS usuario_correo
                FROM solicitud AS s
                JOIN usuario AS u ON u.id = s.usuario_id
                ORDER BY s.creado_en DESC, s.id DESC
                """
            ).fetchall()
        return [dict(fila) for fila in filas]

    def contar_solicitudes(self) -> int:
        with self._conectar() as conexion:
            fila = conexion.execute("SELECT COUNT(*) AS n FROM solicitud").fetchone()
        return int(fila["n"])
