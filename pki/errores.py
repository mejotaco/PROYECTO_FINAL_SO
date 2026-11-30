"""Errores de dominio con mensajes comprensibles para el usuario final."""


class ErrorCriptografia(ValueError):
    """Se lanza cuando un archivo, dato o verificacion criptografica no es valido."""
