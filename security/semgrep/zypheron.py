import hashlib
import os
import pickle
import subprocess

import httpx
import jwt
import requests
import yaml
from sqlalchemy import text


def bad_sql(cursor, table):
    # ruleid: zypheron-sql-interpolated-query
    cursor.execute(f"SELECT * FROM {table}")


def bad_sql_text(table):
    # ruleid: zypheron-sql-interpolated-query
    text(f"SELECT * FROM {table}")


def ok_sql(cursor, user_id):
    # ok: zypheron-sql-interpolated-query
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))


class Store:
    ALLOWED_TABLES = ("cves",)

    def stats(self, cursor):
        for table in self.ALLOWED_TABLES:
            # ok: zypheron-sql-interpolated-query
            cursor.execute(f"SELECT COUNT(*) FROM {table}")


def bad_shell(cmd):
    # ruleid: zypheron-shell-invocation
    subprocess.run(cmd, shell=True)


def bad_system(cmd):
    # ruleid: zypheron-shell-invocation
    os.system(cmd)


def ok_shell(argv):
    # ok: zypheron-shell-invocation
    subprocess.run(argv, shell=False)


def bad_pickle(raw):
    # ruleid: zypheron-dangerous-deserializer
    pickle.loads(raw)


def bad_yaml(raw):
    # ruleid: zypheron-dangerous-deserializer
    yaml.load(raw)


def ok_yaml(raw):
    # ok: zypheron-dangerous-deserializer
    yaml.safe_load(raw)


def bad_eval(expr):
    # ruleid: zypheron-dynamic-exec
    return eval(expr)


def bad_jwt(token, secret):
    # ruleid: zypheron-jwt-decode-unpinned
    return jwt.decode(token, secret)


def ok_jwt(token, secret):
    # ok: zypheron-jwt-decode-unpinned
    return jwt.decode(token, secret, algorithms=["HS256"])


def ok_jwt_kwargs(token, secret):
    decode_kwargs = {"algorithms": ["HS256"], "audience": "authenticated"}
    # ok: zypheron-jwt-decode-unpinned
    return jwt.decode(token, secret, **decode_kwargs)


def bad_jwt_kwargs(token, secret):
    decode_kwargs = {"audience": "authenticated"}
    # ruleid: zypheron-jwt-decode-unpinned
    return jwt.decode(token, secret, **decode_kwargs)


def bad_tls():
    # ruleid: zypheron-tls-verify-disabled
    return httpx.Client(verify=False)


def bad_requests(url):
    # ruleid: zypheron-tls-verify-disabled
    return requests.get(url, verify=False)


def ok_tls():
    # ok: zypheron-tls-verify-disabled
    return httpx.Client(verify=True)


def bad_password(password):
    # ruleid: zypheron-python-weak-hash-password
    return hashlib.md5(password.encode()).hexdigest()
