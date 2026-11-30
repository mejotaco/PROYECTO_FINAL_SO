"""Configuracion comun de pruebas: base de datos aislada por test."""

from pathlib import Path

import pytest

from app import crear_app

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "database" / "schema.sql"


@pytest.fixture
def app(tmp_path):
    return crear_app(
        {
            "DB_PATH": tmp_path / "pki.sqlite",
            "SCHEMA_PATH": SCHEMA_PATH,
            "TESTING": True,
        }
    )


@pytest.fixture
def cliente(app):
    return app.test_client()


DATOS_ADMIN = {
    "nombre": "Ana López",
    "organizacion": "Instituto Tecnológico de Tuxtla Gutiérrez",
    "correo": "ana@ittg.mx",
    "unidad": "Centro de Cómputo",
    "pais": "MX",
    "estado": "Chiapas",
    "ciudad": "Tuxtla Gutierrez",
}

DATOS_USUARIO = {
    "nombre": "Mario Pérez",
    "organizacion": "Instituto Tecnológico de Tuxtla Gutiérrez",
    "correo": "mario@ittg.mx",
    "unidad": "Ing. en Sistemas",
    "pais": "MX",
    "estado": "Chiapas",
    "ciudad": "Tuxtla Gutierrez",
}

DATOS_SOLICITUD = {
    "nombre": "Mario Pérez",
    "correo": "mario@ittg.mx",
    "puesto": "Desarrollador de sistemas",
    "experiencia": "Cinco años de experiencia en seguridad.",
}
