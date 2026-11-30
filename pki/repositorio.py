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
