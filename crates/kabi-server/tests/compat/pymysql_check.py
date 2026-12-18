"""Comprobación manual contra un cliente real de MySQL (PyMySQL).

No la ejecuta `cargo test`. Con un nodo inicializado y `kabid run` escuchando:

    python3 -m venv venv && ./venv/bin/pip install pymysql cryptography
    ./venv/bin/python pymysql_check.py <host> <puerto> <fichero con la contraseña de root>

Comprueba los tres caminos de `caching_sha2_password` y un uso normal. El servidor tiene
que estar recién arrancado (sin entradas previas de root).
"""

import datetime
import decimal
import sys

import pymysql

HOST, PORT = sys.argv[1], int(sys.argv[2])
PASSWORD = open(sys.argv[3]).read().rstrip("\r\n")


def connect(**kw):
    return pymysql.connect(host=HOST, port=PORT, user="root", password=PASSWORD, **kw)


# 1. Sin TLS y sin haber entrado antes: la contraseña no se acepta.
try:
    connect(ssl_disabled=True)
    raise SystemExit("MAL: entró sin TLS la primera vez")
except pymysql.err.OperationalError as e:
    assert e.args[0] == 3159, e.args

# 2. Con TLS (PyMySQL lo negocia solo si el servidor lo ofrece): entra.
c = connect()
assert c._secure
cur = c.cursor()
cur.execute("create database if not exists compat")
cur.execute("use compat")
cur.execute("drop table if exists t")
cur.execute(
    "create table t (id int auto_increment primary key, name varchar(20), "
    "price decimal(8,2), born datetime, big bigint unsigned)"
)
row = ("ana", decimal.Decimal("10.50"), datetime.datetime(2024, 2, 29, 10, 20, 30), 2**64 - 1)
assert cur.execute("insert into t (name, price, born, big) values (%s, %s, %s, %s)", row) == 1
assert cur.lastrowid == 1
cur.executemany("insert into t (name, price) values (%s, %s)", [("b'x", 1), (None, None)])
c.commit()
cur.execute("select name, price, born, big from t order by id")
assert cur.fetchall() == (row, ("b'x", decimal.Decimal("1.00"), None, None), (None,) * 4)
try:
    cur.execute("select * from nope")
    raise SystemExit("MAL: una tabla que no existe no dio error")
except pymysql.err.ProgrammingError as e:
    assert e.args[0] == 1146, e.args
c.begin()
cur.execute("delete from t")
c.rollback()
cur.execute("select count(*) from t")
assert cur.fetchone() == (3,)
c.ping()
cur.execute("drop table t")
c.close()

# 3. Ya entró con su contraseña: ahora basta la respuesta al reto, también sin TLS.
c = connect(ssl_disabled=True)
assert not c._secure
c.close()
print("OK")
