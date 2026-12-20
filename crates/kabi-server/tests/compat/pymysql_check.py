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

# Hito 12. Las columnas dicen de qué tabla salen, y el identificador de la conexión es
# el del saludo.
cur.execute("select id, name as n, price + 1 from t as x where id = 1")
fields = cur._result.fields
assert (fields[0].db, fields[0].table_name, fields[0].org_table, fields[0].org_name) == (
    b"compat",
    "x",
    "t",
    "id",
), vars(fields[0])
assert (fields[1].name, fields[1].org_name, fields[1].org_table) == ("n", "name", "t")
assert fields[2].org_table == "" and fields[2].table_name == ""
cur.execute("select connection_id()")
assert cur.fetchone() == (c.thread_id(),)

# Otra conexión corta una consulta en curso: la conexión cortada sigue viva.
import threading
import time

cur.execute("create table big (x int primary key)")
cur.execute("insert into big values " + ",".join(f"({i})" for i in range(400)))
c.commit()
killer = connect()
slow = "select count(*) from big a join big b join big c where a.x + b.x + c.x < 0"


def kill_soon():
    time.sleep(0.5)
    killer.cursor().execute(f"kill query {c.thread_id()}")


t = threading.Thread(target=kill_soon)
t.start()
started = time.time()
try:
    cur.execute(slow)
    raise SystemExit("MAL: la consulta cortada acabó")
except pymysql.err.OperationalError as e:
    assert e.args[0] == 1317, e.args
t.join()
assert time.time() - started < 10
cur.execute("select count(*) from big")
assert cur.fetchone() == (400,)
# Y `max_execution_time` la corta sola.
cur.execute("set max_execution_time = 300")
try:
    cur.execute(slow)
    raise SystemExit("MAL: la consulta no se cortó por tiempo")
except pymysql.err.OperationalError as e:
    assert e.args[0] == 3024, e.args
cur.execute("set max_execution_time = 0")
# Hito 14: con el motor ocupado, una conexión nueva entra, ve en la lista qué lo tiene
# ocupado y lo corta con el identificador que ha visto.
found = []


def look_and_kill():
    time.sleep(0.5)
    # PyMySQL envía `SET NAMES` y `SET AUTOCOMMIT` al conectar: se responden ya.
    late = connect()
    lc = late.cursor()
    lc.execute("show processlist")
    rows = lc.fetchall()
    names = [d[0] for d in lc.description]
    assert names == ["Id", "User", "Host", "db", "Command", "Time", "State", "Info"], names
    busy = [r for r in rows if r[0] != late.thread_id() and r[4] == "Query"]
    found.extend(busy)
    lc.execute(f"kill query {busy[0][0]}")
    late.close()


t = threading.Thread(target=look_and_kill)
t.start()
started = time.time()
try:
    cur.execute(slow)
    raise SystemExit("MAL: la consulta cortada desde una conexión nueva acabó")
except pymysql.err.OperationalError as e:
    assert e.args[0] == 1317, e.args
t.join()
assert time.time() - started < 10
assert len(found) == 1 and found[0][0] == c.thread_id(), found
assert found[0][7].startswith("SELECT COUNT(*)"), found
# `KILL` a secas cierra la conexión.
victim = connect()
killer.cursor().execute(f"kill {victim.thread_id()}")
try:
    victim.cursor().execute("select 1")
    raise SystemExit("MAL: la conexión cortada sigue abierta")
except (pymysql.err.OperationalError, pymysql.err.InterfaceError):
    pass
killer.close()
cur.execute("drop table big")
cur.execute("drop table t")
c.close()

# 3. Ya entró con su contraseña: ahora basta la respuesta al reto, también sin TLS.
c = connect(ssl_disabled=True)
assert not c._secure
c.close()
print("OK")
