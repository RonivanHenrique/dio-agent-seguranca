import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing

BANCO_DADOS = "banco_de_dados.db"
ITERACOES_PBKDF2 = 600_000
TAMANHO_SALT = 16
TAMANHO_MAXIMO_USUARIO = 255
TAMANHO_MAXIMO_SENHA = 1024


def gerar_hash_senha(senha):
    """Gera um hash PBKDF2 para armazenar, nunca a senha em texto puro."""
    if not isinstance(senha, str) or not senha or len(senha) > TAMANHO_MAXIMO_SENHA:
        raise ValueError("A senha deve ser uma string válida.")

    salt = secrets.token_bytes(TAMANHO_SALT)
    derivacao = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, ITERACOES_PBKDF2
    )
    return f"pbkdf2_sha256${ITERACOES_PBKDF2}${salt.hex()}${derivacao.hex()}"


def _verificar_hash_senha(senha, hash_armazenado):
    if not isinstance(hash_armazenado, str):
        return False

    try:
        algoritmo, iteracoes, salt_hex, derivacao_hex = hash_armazenado.split("$")
        if algoritmo != "pbkdf2_sha256" or int(iteracoes) != ITERACOES_PBKDF2:
            return False
        salt = bytes.fromhex(salt_hex)
        derivacao_esperada = bytes.fromhex(derivacao_hex)
    except (ValueError, TypeError):
        return False

    if len(salt) != TAMANHO_SALT or len(derivacao_esperada) != 32:
        return False

    derivacao_calculada = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, ITERACOES_PBKDF2
    )
    return hmac.compare_digest(derivacao_calculada, derivacao_esperada)


def fazer_login(usuario, senha):
    """Autentica usando username parametrizado e hash de senha."""
    if (
        not isinstance(usuario, str)
        or not usuario
        or len(usuario) > TAMANHO_MAXIMO_USUARIO
        or not isinstance(senha, str)
        or not senha
        or len(senha) > TAMANHO_MAXIMO_SENHA
    ):
        return "Acesso Negado!"

    try:
        with closing(sqlite3.connect(BANCO_DADOS, timeout=5)) as conexao:
            resultado = conexao.execute(
                "SELECT password_hash FROM usuarios WHERE username = ? LIMIT 1",
                (usuario,),
            ).fetchone()
    except sqlite3.Error:
        # Falha fechada: erro de banco nunca concede acesso.
        return "Acesso Negado!"

    if resultado is not None and _verificar_hash_senha(senha, resultado[0]):
        return "Acesso Permitido!"
    return "Acesso Negado!"
