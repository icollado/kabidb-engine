//! Analizador de sentencias: texto normalizado, errores y límites.

use kabi_sql::ast::*;
use kabi_sql::{Parsed, SqlError, digest, digest_text, parse, parse_all};

fn ok(sql: &str) -> Parsed {
    parse(sql).unwrap_or_else(|e| panic!("{sql}: {e}"))
}

/// Texto normalizado de `sql`; comprueba además que analizarlo da el mismo árbol.
fn norm(sql: &str) -> String {
    let a = ok(sql);
    let text = a.statement.to_string();
    let b = ok(&text);
    assert_eq!(a.statement, b.statement, "{sql}\n→ {text}");
    assert_eq!(text, b.statement.to_string());
    text
}

fn err(sql: &str) -> SqlError {
    match parse(sql) {
        Ok(p) => panic!("{sql}: se esperaba un error, da {}", p.statement),
        Err(e) => e,
    }
}

#[test]
fn select_normalizes() {
    let cases = [
        ("select 1", "SELECT 1"),
        (
            "SELECT a, b AS x, t.c 'y' FROM t",
            "SELECT `a`, `b` AS `x`, `t`.`c` AS `y` FROM `t`",
        ),
        (
            "select * from s.t where a = 1 and b < 2",
            "SELECT * FROM `s`.`t` WHERE ((`a` = 1) AND (`b` < 2))",
        ),
        (
            "select t.*, s.t.* from s.t",
            "SELECT `t`.*, `s`.`t`.* FROM `s`.`t`",
        ),
        (
            "select distinct a from t order by a desc, b limit 10 offset 5",
            "SELECT DISTINCT `a` FROM `t` ORDER BY `a` DESC, `b` LIMIT 10 OFFSET 5",
        ),
        (
            "select a from t limit 5, 10",
            "SELECT `a` FROM `t` LIMIT 10 OFFSET 5",
        ),
        (
            "select count(*), sum(distinct a), max(b) from t group by c having count(*) > 1",
            "SELECT COUNT(*), SUM(DISTINCT `a`), MAX(`b`) FROM `t` GROUP BY `c` HAVING (COUNT(*) > 1)",
        ),
        (
            "select a from t for update skip locked",
            "SELECT `a` FROM `t` FOR UPDATE SKIP LOCKED",
        ),
        (
            "select a from t lock in share mode",
            "SELECT `a` FROM `t` FOR SHARE",
        ),
        (
            "select ?, @x, @@sql_mode, @@global.max_connections",
            "SELECT ?, @`x`, @@sql_mode, @@global.max_connections",
        ),
        ("select 1 from dual", "SELECT 1"),
        ("select a x from t y", "SELECT `a` AS `x` FROM `t` AS `y`"),
        ("select `select` from `from`", "SELECT `select` FROM `from`"),
    ];
    for (sql, want) in cases {
        assert_eq!(norm(sql), want, "{sql}");
    }
}

#[test]
fn joins_and_subqueries_normalize() {
    let cases = [
        (
            "select * from a join b on a.x = b.x left join c using (y)",
            "SELECT * FROM ((`a` INNER JOIN `b` ON (`a`.`x` = `b`.`x`)) LEFT JOIN `c` USING (`y`))",
        ),
        (
            "select * from a, b cross join c",
            "SELECT * FROM `a`, (`b` INNER JOIN `c`)",
        ),
        (
            "select * from a right outer join (b join c on b.i = c.i) on a.i = b.i",
            "SELECT * FROM (`a` RIGHT JOIN (`b` INNER JOIN `c` ON (`b`.`i` = `c`.`i`)) ON (`a`.`i` = `b`.`i`))",
        ),
        (
            "select * from (select 1 as x) d",
            "SELECT * FROM (SELECT 1 AS `x`) AS `d`",
        ),
        (
            "select * from ((select 1 as x) d join t on d.x = t.x)",
            "SELECT * FROM ((SELECT 1 AS `x`) AS `d` INNER JOIN `t` ON (`d`.`x` = `t`.`x`))",
        ),
        (
            "select (select max(a) from t), exists (select 1 from u)",
            "SELECT (SELECT MAX(`a`) FROM `t`), EXISTS (SELECT 1 FROM `u`)",
        ),
        (
            "select a from t where a in (select b from u) and c not in (select 1)",
            "SELECT `a` FROM `t` WHERE ((`a` IN (SELECT `b` FROM `u`)) AND (`c` NOT IN (SELECT 1)))",
        ),
        ("select ((select 1) + 2)", "SELECT ((SELECT 1) + 2)"),
        (
            "select 1 union select 2 union all select 3 order by 1 limit 2",
            "SELECT 1 UNION SELECT 2 UNION ALL SELECT 3 ORDER BY 1 LIMIT 2",
        ),
        (
            "(select 1 order by 1 limit 1) union (select 2)",
            "(SELECT 1 ORDER BY 1 LIMIT 1) UNION SELECT 2",
        ),
        (
            "select 1 union (select 2 union all select 3)",
            "SELECT 1 UNION (SELECT 2 UNION ALL SELECT 3)",
        ),
        ("((select 1))", "SELECT 1"),
        (
            "with recursive c (a, b) as (select 1, 2 union all select a, b from c), d as (select 1) select * from c, d",
            "WITH RECURSIVE `c` (`a`, `b`) AS (SELECT 1, 2 UNION ALL SELECT `a`, `b` FROM `c`), `d` AS (SELECT 1) SELECT * FROM `c`, `d`",
        ),
        (
            "select (with c as (select 1) select * from c) from (with d as (select 2) select * from d) e",
            "SELECT (WITH `c` AS (SELECT 1) SELECT * FROM `c`) FROM (WITH `d` AS (SELECT 2) SELECT * FROM `d`) AS `e`",
        ),
        (
            "with c as (select 1) (select * from c) union (with d as (select 2) select * from d) limit 1",
            "WITH `c` AS (SELECT 1) SELECT * FROM `c` UNION (WITH `d` AS (SELECT 2) SELECT * FROM `d`) LIMIT 1",
        ),
        (
            "select a in (with c as (select 1) select * from c)",
            "SELECT (`a` IN (WITH `c` AS (SELECT 1) SELECT * FROM `c`))",
        ),
        (
            "select row_number() over (partition by a order by b desc rows 2 preceding), sum(x) over w, count(*) over (w order by c range between unbounded preceding and 1 following) from t window w as (partition by a), v as (w order by b)",
            "SELECT ROW_NUMBER() OVER (PARTITION BY `a` ORDER BY `b` DESC ROWS BETWEEN 2 PRECEDING AND CURRENT ROW), SUM(`x`) OVER `w`, COUNT(*) OVER (`w` ORDER BY `c` RANGE BETWEEN UNBOUNDED PRECEDING AND 1 FOLLOWING) FROM `t` WINDOW `w` AS (PARTITION BY `a`), `v` AS (`w` ORDER BY `b`)",
        ),
        (
            "select lag(a, 1, 0) respect nulls over (), nth_value(a, 2) from first over (rows between ? preceding and unbounded following) from t",
            "SELECT LAG(`a`, 1, 0) OVER (), NTH_VALUE(`a`, 2) OVER (ROWS BETWEEN ? PRECEDING AND UNBOUNDED FOLLOWING) FROM `t`",
        ),
        (
            "update t join u on u.a = t.a set t.x = 1, u.y = default where t.b > 1",
            "UPDATE (`t` INNER JOIN `u` ON (`u`.`a` = `t`.`a`)) SET `t`.`x` = 1, `u`.`y` = DEFAULT WHERE (`t`.`b` > 1)",
        ),
        (
            "update t, u as v set x = 1, s.v.y = 2",
            "UPDATE `t`, `u` AS `v` SET `x` = 1, `s`.`v`.`y` = 2",
        ),
        (
            "update (select 1 as a) d join t on t.a = d.a set t.b = d.a",
            "UPDATE ((SELECT 1 AS `a`) AS `d` INNER JOIN `t` ON (`t`.`a` = `d`.`a`)) SET `t`.`b` = `d`.`a`",
        ),
        (
            "delete t, s.u.* from t join u",
            "DELETE `t`, `s`.`u` FROM (`t` INNER JOIN `u`)",
        ),
        (
            "delete from t.*, u using t, u where t.a = u.a",
            "DELETE `t`, `u` FROM `t`, `u` WHERE (`t`.`a` = `u`.`a`)",
        ),
        ("delete from t using t, u", "DELETE `t` FROM `t`, `u`"),
        (
            "delete from t using_ where a = 1",
            "DELETE FROM `t` AS `using_` WHERE (`a` = 1)",
        ),
        // `INTERSECT` liga más fuerte que `UNION` y `EXCEPT`.
        (
            "select 1 union select 2 intersect select 3 except all select 4",
            "SELECT 1 UNION (SELECT 2 INTERSECT SELECT 3) EXCEPT ALL SELECT 4",
        ),
        (
            "(select 1 union select 2) intersect distinct select 3 intersect all select 4",
            "(SELECT 1 UNION SELECT 2) INTERSECT SELECT 3 INTERSECT ALL SELECT 4",
        ),
        (
            "select 1 except (select 2 except select 3)",
            "SELECT 1 EXCEPT (SELECT 2 EXCEPT SELECT 3)",
        ),
    ];
    for (sql, want) in cases {
        assert_eq!(norm(sql), want, "{sql}");
    }
}

#[test]
fn dml_normalizes() {
    let cases = [
        (
            "insert into t values (1, 'a'), (default, null)",
            "INSERT INTO `t` VALUES (1, 'a'), (DEFAULT, NULL)",
        ),
        (
            "insert ignore t (a, b) value (1, 2) on duplicate key update b = b + 1",
            "INSERT IGNORE INTO `t` (`a`, `b`) VALUES (1, 2) ON DUPLICATE KEY UPDATE `b` = (`b` + 1)",
        ),
        (
            "insert into t set a = 1, b = default",
            "INSERT INTO `t` (`a`, `b`) VALUES (1, DEFAULT)",
        ),
        ("insert into t () values ()", "INSERT INTO `t` () VALUES ()"),
        (
            "insert into t (a) select b from u",
            "INSERT INTO `t` (`a`) SELECT `b` FROM `u`",
        ),
        (
            "insert into t (select b from u)",
            "INSERT INTO `t` SELECT `b` FROM `u`",
        ),
        (
            "replace into s.t values (1)",
            "REPLACE INTO `s`.`t` VALUES (1)",
        ),
        (
            "update t x set a = 1, x.b = default where c = ? order by a limit 3",
            "UPDATE `t` AS `x` SET `a` = 1, `b` = DEFAULT WHERE (`c` = ?) ORDER BY `a` LIMIT 3",
        ),
        (
            "delete from t where a between 1 and 2 limit 1",
            "DELETE FROM `t` WHERE (`a` BETWEEN 1 AND 2) LIMIT 1",
        ),
    ];
    for (sql, want) in cases {
        assert_eq!(norm(sql), want, "{sql}");
    }
}

#[test]
fn create_table_normalizes() {
    let sql = "CREATE TABLE IF NOT EXISTS shop.orders (
        id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
        customer INT(11) NOT NULL REFERENCES customers (id) ON DELETE CASCADE,
        code VARCHAR(20) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin UNIQUE,
        total DECIMAL(10,2) DEFAULT 0.00 CHECK (total >= 0),
        note TEXT COMMENT 'libre',
        created DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
        ok BOOL DEFAULT TRUE,
        KEY by_customer (customer, created DESC),
        CONSTRAINT positive CHECK (orders.total < 1000000) NOT ENFORCED,
        CONSTRAINT fk2 FOREIGN KEY (code) REFERENCES shop.codes (code) ON UPDATE SET NULL
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci AUTO_INCREMENT=7 COMMENT='pedidos'";
    let want = "CREATE TABLE IF NOT EXISTS `shop`.`orders` (\
`id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, \
`customer` INT NOT NULL, \
`code` VARCHAR(20) COLLATE utf8mb4_0900_bin, \
`total` DECIMAL(10,2) DEFAULT (0.00), \
`note` TEXT COMMENT 'libre', \
`created` DATETIME(3) NOT NULL DEFAULT (NOW(3)), \
`ok` TINYINT DEFAULT (TRUE), \
PRIMARY KEY (`id`), \
FOREIGN KEY (`customer`) REFERENCES `customers` (`id`) ON DELETE CASCADE ON UPDATE RESTRICT, \
UNIQUE KEY (`code`), \
CHECK ((`total` >= 0)), \
KEY `by_customer` (`customer`, `created` DESC), \
CONSTRAINT `positive` CHECK ((`total` < 1000000)) NOT ENFORCED, \
CONSTRAINT `fk2` FOREIGN KEY (`code`) REFERENCES `shop`.`codes` (`code`) ON DELETE RESTRICT ON UPDATE SET NULL) \
ENGINE=`InnoDB` COLLATE=utf8mb4_0900_ai_ci COLLATE=utf8mb4_0900_ai_ci AUTO_INCREMENT=7 COMMENT='pedidos'";
    assert_eq!(norm(sql), want);
}

#[test]
fn column_types() {
    let col = |ty: &str| -> String {
        let s = norm(&format!("create table t (c {ty})"));
        s["CREATE TABLE `t` (`c` ".len()..s.len() - 1].to_string()
    };
    let cases = [
        ("tinyint(1) unsigned", "TINYINT UNSIGNED"),
        ("smallint", "SMALLINT"),
        ("mediumint signed", "MEDIUMINT"),
        ("integer", "INT"),
        ("bigint", "BIGINT"),
        ("float", "FLOAT"),
        ("float(30)", "DOUBLE"),
        ("double precision", "DOUBLE"),
        ("real", "DOUBLE"),
        ("numeric", "DECIMAL(10,0)"),
        ("dec(5)", "DECIMAL(5,0)"),
        ("char", "CHAR(1)"),
        ("char(3) binary", "CHAR(3) COLLATE utf8mb4_0900_bin"),
        (
            "varchar(10) collate utf8mb4_bin",
            "VARCHAR(10) COLLATE utf8mb4_0900_bin",
        ),
        (
            "varchar(10) charset utf8mb4",
            "VARCHAR(10) COLLATE utf8mb4_0900_ai_ci",
        ),
        ("binary", "BINARY(1)"),
        ("varbinary(16)", "VARBINARY(16)"),
        ("text", "TEXT"),
        ("blob", "BLOB"),
        ("date", "DATE"),
        ("datetime", "DATETIME"),
        ("timestamp(6)", "TIMESTAMP(6)"),
        ("time(2)", "TIME(2)"),
        ("year(4)", "YEAR"),
        (
            "serial",
            "BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, UNIQUE KEY (`c`)",
        ),
        (
            "varchar(5) default 'a' collate utf8mb4_bin",
            "VARCHAR(5) COLLATE utf8mb4_0900_bin DEFAULT ('a')",
        ),
        (
            "varchar(5) default ('a' collate utf8mb4_bin)",
            "VARCHAR(5) DEFAULT (('a' COLLATE utf8mb4_0900_bin))",
        ),
        ("int default -1", "INT DEFAULT ((-1))"),
    ];
    for (ty, want) in cases {
        assert_eq!(col(ty), want, "{ty}");
    }
}

#[test]
fn ddl_normalizes() {
    let cases = [
        (
            "create database if not exists d default character set utf8mb4 collate utf8mb4_bin",
            "CREATE DATABASE IF NOT EXISTS `d` COLLATE utf8mb4_0900_bin",
        ),
        ("create schema d", "CREATE DATABASE `d`"),
        ("drop schema if exists d", "DROP DATABASE IF EXISTS `d`"),
        ("use d", "USE `d`"),
        (
            "drop table if exists a, s.b cascade purge",
            "DROP TABLE IF EXISTS `a`, `s`.`b` PURGE",
        ),
        (
            "create unique index i using btree on t (a desc, b) comment 'x'",
            "CREATE UNIQUE INDEX `i` ON `t` (`a` DESC, `b`)",
        ),
        ("drop index i on t", "DROP INDEX `i` ON `t`"),
        (
            "alter table t add c int not null default 0, drop column d, add index (c)",
            "ALTER TABLE `t` ADD COLUMN `c` INT NOT NULL DEFAULT (0), DROP COLUMN `d`, ADD KEY (`c`)",
        ),
        (
            "alter table t add column c int unique check (c > 0)",
            "ALTER TABLE `t` ADD COLUMN `c` INT, ADD UNIQUE KEY (`c`), ADD CHECK ((`c` > 0))",
        ),
        (
            "alter table t add constraint f foreign key (a) references p (id) on delete set default not valid",
            "ALTER TABLE `t` ADD CONSTRAINT `f` FOREIGN KEY (`a`) REFERENCES `p` (`id`) ON DELETE SET DEFAULT ON UPDATE RESTRICT NOT VALID",
        ),
        (
            "alter table t drop primary key, drop key k, drop foreign key f, drop check c, drop constraint x",
            "ALTER TABLE `t` DROP PRIMARY KEY, DROP INDEX `k`, DROP FOREIGN KEY `f`, DROP CHECK `c`, DROP CONSTRAINT `x`",
        ),
        (
            "alter table t alter check c not enforced, alter constraint f enforced, validate constraint f",
            "ALTER TABLE `t` ALTER CHECK `c` NOT ENFORCED, ALTER CONSTRAINT `f` ENFORCED, VALIDATE CONSTRAINT `f`",
        ),
        (
            "alter table t rename to s.u",
            "ALTER TABLE `t` RENAME TO `s`.`u`",
        ),
        ("alter table t disable keys", "ALTER TABLE `t` DISABLE KEYS"),
        (
            "flashback table t to before drop rename to u",
            "FLASHBACK TABLE `t` TO BEFORE DROP RENAME TO `u`",
        ),
        ("undrop table s.t", "FLASHBACK TABLE `s`.`t` TO BEFORE DROP"),
        ("purge table t", "PURGE TABLE `t`"),
        ("purge recyclebin", "PURGE RECYCLEBIN"),
        (
            "export schema hr, ventas target 'postgresql:16' options (if_not_exists, strict, warnings 'json') dry run",
            "EXPORT SCHEMA `hr`, `ventas` TARGET 'postgresql:16' OPTIONS (if_not_exists, strict, warnings 'json') DRY RUN",
        ),
        (
            "export schema hr target 'sqlserver:2022:standard' to datasource erp",
            "EXPORT SCHEMA `hr` TARGET 'sqlserver:2022:standard' TO DATASOURCE `erp`",
        ),
    ];
    for (sql, want) in cases {
        assert_eq!(norm(sql), want, "{sql}");
    }
}

#[test]
fn session_statements_normalize() {
    let cases = [
        ("begin", "START TRANSACTION"),
        (
            "start transaction with consistent snapshot, read only",
            "START TRANSACTION READ ONLY",
        ),
        ("commit work and no chain", "COMMIT"),
        ("rollback", "ROLLBACK"),
        ("rollback to sp", "ROLLBACK TO SAVEPOINT `sp`"),
        ("savepoint sp", "SAVEPOINT `sp`"),
        ("release savepoint sp", "RELEASE SAVEPOINT `sp`"),
        (
            "set autocommit = 0, @a := 1 + 2, global max_connections = 10",
            "SET @@session.autocommit = 0, @`a` = (1 + 2), @@global.max_connections = 10",
        ),
        (
            "set sql_mode = ANSI, foreign_key_checks = off, @@session.x = default",
            "SET @@session.sql_mode = 'ANSI', @@session.foreign_key_checks = 'off', @@session.x = DEFAULT",
        ),
        (
            "set names utf8mb4 collate utf8mb4_bin",
            "SET NAMES utf8mb4 COLLATE utf8mb4_0900_bin",
        ),
        (
            "set names 'utf8mb4'",
            "SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci",
        ),
        (
            "set session transaction isolation level repeatable read, read only",
            "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY",
        ),
        (
            "set transaction read write, autocommit = 1",
            "SET TRANSACTION READ WRITE, @@session.autocommit = 1",
        ),
        ("show databases like 'a%'", "SHOW DATABASES LIKE 'a%'"),
        ("show full tables in d", "SHOW TABLES FROM `d`"),
        ("show columns from t from d", "SHOW COLUMNS FROM `d`.`t`"),
        ("describe t", "SHOW COLUMNS FROM `t`"),
        ("show keys from t", "SHOW INDEX FROM `t`"),
        ("show create table s.t", "SHOW CREATE TABLE `s`.`t`"),
        (
            "show global variables like 'max%'",
            "SHOW GLOBAL VARIABLES LIKE 'max%'",
        ),
        ("show variables", "SHOW SESSION VARIABLES"),
        ("show warnings", "SHOW WARNINGS"),
        ("show recyclebin", "SHOW RECYCLEBIN"),
        ("show processlist", "SHOW PROCESSLIST"),
        ("SHOW FULL PROCESSLIST;", "SHOW FULL PROCESSLIST"),
        ("explain select 1", "EXPLAIN FORMAT=TREE SELECT 1"),
        (
            "explain analyze select 1",
            "EXPLAIN ANALYZE FORMAT=TREE SELECT 1",
        ),
        (
            "explain format = json delete from t",
            "EXPLAIN FORMAT=JSON DELETE FROM `t`",
        ),
        (
            "lock tables a write, b read",
            "LOCK TABLES `a` WRITE, `b` READ",
        ),
        ("unlock tables", "UNLOCK TABLES"),
        ("analyze table a", "ANALYZE TABLE `a`"),
        (
            "analyze no_write_to_binlog table a, db.b",
            "ANALYZE TABLE `a`, `db`.`b`",
        ),
        ("analyze local table a", "ANALYZE TABLE `a`"),
        ("prepare q from 'select ?'", "PREPARE `q` FROM 'select ?'"),
        ("prepare q from @texto", "PREPARE `q` FROM @`texto`"),
        ("execute q", "EXECUTE `q`"),
        (
            "execute q using @a, @`b c`",
            "EXECUTE `q` USING @`a`, @`b c`",
        ),
        ("deallocate prepare q", "DEALLOCATE PREPARE `q`"),
        ("drop prepare q", "DEALLOCATE PREPARE `q`"),
        (
            "create user if not exists ana@localhost identified by '***', 'b c' account lock",
            "CREATE USER IF NOT EXISTS 'ana'@'localhost' IDENTIFIED BY '***', 'b c'@'%' ACCOUNT LOCK",
        ),
        (
            "alter user ana failed_login_attempts 3 password_lock_time unbounded password expire",
            "ALTER USER 'ana'@'%' FAILED_LOGIN_ATTEMPTS 3 PASSWORD_LOCK_TIME UNBOUNDED PASSWORD EXPIRE",
        ),
        (
            "drop user if exists ana, `b`@'%'",
            "DROP USER IF EXISTS 'ana'@'%', 'b'@'%'",
        ),
        ("create role lector", "CREATE ROLE 'lector'@'%'"),
        ("drop role lector", "DROP ROLE 'lector'@'%'"),
        ("set password = '***'", "SET PASSWORD = '***'"),
        (
            "grant select, insert on app.* to ana with grant option",
            "GRANT SELECT, INSERT, GRANT OPTION ON `app`.* TO 'ana'@'%'",
        ),
        (
            "grant all privileges on *.* to ana, bea@localhost",
            "GRANT ALL ON *.* TO 'ana'@'%', 'bea'@'localhost'",
        ),
        (
            "grant create user on * to ana",
            "GRANT CREATE USER ON * TO 'ana'@'%'",
        ),
        (
            "revoke grant option, delete on table app.t from ana",
            "REVOKE GRANT OPTION, DELETE ON `app`.`t` FROM 'ana'@'%'",
        ),
        ("grant usage on t to ana", "GRANT USAGE ON `t` TO 'ana'@'%'"),
        (
            "grant lector, 'select' to ana",
            "GRANT 'lector'@'%', 'select'@'%' TO 'ana'@'%'",
        ),
        (
            "revoke lector from ana",
            "REVOKE 'lector'@'%' FROM 'ana'@'%'",
        ),
        ("set role default", "SET ROLE DEFAULT"),
        ("set role none", "SET ROLE NONE"),
        ("set role all", "SET ROLE ALL"),
        ("set role a, b@h", "SET ROLE 'a'@'%', 'b'@'h'"),
        (
            "set default role all to ana",
            "SET DEFAULT ROLE ALL TO 'ana'@'%'",
        ),
        (
            "set default role a to ana",
            "SET DEFAULT ROLE 'a'@'%' TO 'ana'@'%'",
        ),
        ("show grants", "SHOW GRANTS"),
        ("show grants for ana@'%'", "SHOW GRANTS FOR 'ana'@'%'"),
    ];
    for (sql, want) in cases {
        assert_eq!(norm(sql), want, "{sql}");
    }
}

#[test]
fn errors_carry_mysql_codes() {
    let cases = [
        ("", 1065),
        (";;", 1065),
        ("selec 1", 1064),
        ("select from t", 1064),
        ("select 1 2", 1064),
        ("select * from (select 1)", 1248),
        ("select * from t where", 1064),
        ("select nofunc(1)", 1305),
        ("create table t (a int, check ((select 1) > 0))", 3815),
        ("create table t (a int, check (a > @x))", 3816),
        ("create table t (a int, check (u.a > 0))", 3820),
        ("create table t (a int default (select 1))", 1067),
        ("create table t (a varchar(10) collate latin1_bin)", 1273),
        ("create table t (a varchar(10) charset latin1)", 1115),
        ("create table t (a int) engine=nope", 1286),
        ("create table t (a char(300))", 1074),
        ("create table t (a decimal(70))", 1426),
        ("create table t (a decimal(10,31))", 1425),
        ("create table t (a decimal(3,5))", 1427),
        ("create table t (a datetime(7))", 1426),
        ("create table t (a foo)", 1064),
    ];
    for (sql, code) in cases {
        assert_eq!(err(sql).code, code, "{sql}: {}", err(sql));
    }
}

/// Lo que MySQL admite y aquí aún no existe da 1235; nada se ignora en silencio.
#[test]
fn pending_features_are_refused_not_ignored() {
    let cases = [
        "create table c (a int, foreign key (a) references p (id) match full)",
        "create table c (a int references p (id) match partial)",
        "create table t (a int) partition by hash (a)",
        "create table t (a int as (1))",
        "create table t (a int generated always as (1))",
        "create table t (a timestamp on update current_timestamp)",
        "create table t (a json)",
        "create table t (a longtext)",
        "create table t (a enum('x'))",
        "create table t (a set('x'))",
        "create table t (a int zerofill)",
        "create table t (a varchar(9), key (a(3)))",
        "create table t (a int, key ((a + 1)))",
        "create table t (a text, fulltext (a))",
        "create table t like u",
        "create table t (a int) select 1",
        "create temporary table t (a int)",
        "create view v as select 1",
        "alter table t modify a int",
        "alter table t add a int after b",
        "select a from t natural join u",
        "select count(distinct a) over () from t",
        "select sum(a) over (order by b groups 1 preceding) from t",
        "select lag(a) ignore nulls over () from t",
        "select sum(a) over (order by b range interval 1 day preceding) from t",
        "select sum(a) over (order by b rows 1.5 preceding) from t",
        "select nth_value(a, 1) from last over () from t",
        "select sum(a) over (rows unbounded preceding exclude current row) from t",
        "select group_concat(a) from t",
        "select a from t group by a with rollup",
        "select a into @x from t",
        "select a from t use index (i)",
        "with c as (select 1) update t set a = 1",
        "with c as (select 1) delete from t",
        "insert into t values (1) on duplicate key update a = values(a)",
        "truncate table t",
        "commit and chain",
        "set persist max_connections = 1",
        "explain format = traditional select 1",
        "explain analyze format = json select 1",
        "create table t (a varchar(3) charset binary)",
    ];
    for sql in cases {
        let e = err(sql);
        assert_eq!(e.code, 1235, "{sql}: {e}");
    }
}

#[test]
fn syntax_errors_say_where() {
    let e = err("select a\nfrom t\nwhere a = = 1");
    assert_eq!((e.code, e.line), (1064, 3));
    assert!(e.message.contains("cerca de '= 1'"), "{}", e.message);
    assert_eq!(&"select a\nfrom t\nwhere a = = 1"[e.pos..], "= 1");
}

/// Una inyección no puede colar una segunda sentencia: hay que pedir varias.
#[test]
fn one_statement_unless_asked() {
    assert_eq!(norm("select 1;"), "SELECT 1");
    let e = err("select 1; drop table t");
    assert_eq!(e.code, 1064);
    let all = parse_all("select 1; ; drop table t;").expect("dos sentencias");
    assert_eq!(all.len(), 2);
    assert_eq!(all[1].statement.to_string(), "DROP TABLE `t`");
}

#[test]
fn params_are_numbered_per_statement() {
    let p = ok("select ? from t where a = ? and b in (select ? from u) limit ?");
    assert_eq!(p.params, 4);
    let Statement::Select(q) = &p.statement else {
        panic!()
    };
    assert_eq!(
        q.limit.as_ref().expect("limit").count,
        Expr::Ext(Ext::Param(3))
    );
    let all = parse_all("select ?; select ?, ?").expect("dos");
    assert_eq!((all[0].params, all[1].params), (1, 2));
    // Un intento fallido de leer `((SELECT ?) + ?)` como subconsulta no cuenta dos veces.
    assert_eq!(ok("select ((select ?) + ?)").params, 2);
}

/// Los comentarios con versión de `mysqldump` se ejecutan si la versión no pasa de la
/// que se emula; las pistas se ignoran con aviso.
#[test]
fn versioned_comments_run_like_mysql() {
    assert_eq!(
        norm("/*!40101 SET NAMES utf8mb4 */"),
        "SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci"
    );
    assert_eq!(
        norm("/*!40000 ALTER TABLE `t` DISABLE KEYS */;"),
        "ALTER TABLE `t` DISABLE KEYS"
    );
    assert_eq!(norm("select 1 /*!90000 + 1 */"), "SELECT 1");
    assert_eq!(norm("select 1 /*! + 1 */"), "SELECT (1 + 1)");
    assert_eq!(norm("select 1 /* + 1 */ -- fin\n"), "SELECT 1");
    assert_eq!(err("select 1 /*!40000 + 1").code, 1064);
    let p = ok("select /*+ NO_INDEX(t) */ a from t");
    assert_eq!(p.statement.to_string(), "SELECT `a` FROM `t`");
    assert_eq!(p.warnings.len(), 1);
}

#[test]
fn accepted_without_effect_warns() {
    for sql in [
        "create table t (a int) engine=MyISAM",
        "create table t (a int) row_format=dynamic",
        "create table t (a varchar(3) charset utf8)",
        "create table t (a int, key k using hash (a))",
    ] {
        assert_eq!(ok(sql).warnings.len(), 1, "{sql}");
    }
    assert!(
        ok("create table t (a int) engine=innodb")
            .warnings
            .is_empty()
    );
}

#[test]
fn limits_hold() {
    // Los hilos que analizan necesitan la pila de `expr::STACK_SIZE`.
    std::thread::Builder::new()
        .stack_size(kabi_sql::expr::STACK_SIZE)
        .spawn(limits)
        .expect("hilo")
        .join()
        .expect("sin pánico");
}

fn limits() {
    let nested = |n: usize| format!("select {}1{}", "(select ".repeat(n), ")".repeat(n));
    ok(&nested(63));
    assert_eq!(err(&nested(64)).code, 1473);
    let union = |n: usize| vec!["select 1"; n].join(" union ");
    ok(&union(256));
    assert_eq!(err(&union(257)).code, 1235);
    let tables = |n: usize| {
        format!(
            "select 1 from {}",
            (0..n)
                .map(|i| format!("t{i}"))
                .collect::<Vec<_>>()
                .join(" join ")
        )
    };
    ok(&tables(61));
    assert_eq!(err(&tables(62)).code, 1116);
    assert_eq!(
        err(&format!("select {}1{}", "(".repeat(600), ")".repeat(600))).code,
        1473
    );
    let deep_join = format!("select 1 from {}t{}", "(".repeat(2000), ")".repeat(2000));
    assert_eq!(err(&deep_join).code, 1473);
}

#[test]
fn digest_ignores_values_only() {
    let d = |sql: &str| digest_text(&ok(sql).statement);
    assert_eq!(
        d("select a from t where b = 1 and c = 'x'"),
        d("select a from t where b = 2 and c = 'y'")
    );
    assert_eq!(
        d("select a from t where b = 1"),
        "SELECT `a` FROM `t` WHERE ( `b` = ? )"
    );
    assert_ne!(
        d("select a from t where b = 1"),
        d("select a from t where c = 1")
    );
    assert_eq!(
        d("select a from t where b in (1, 2, 3)"),
        d("select a from t where b in (4, 5)")
    );
    assert_eq!(
        d("insert into t values (1, 'a')"),
        d("insert into t values (2, 'b'), (3, 'c'), (4, null)")
    );
    assert_eq!(
        d("insert into t values (1, 2)"),
        "INSERT INTO `t` VALUES ( ... )"
    );
    assert_eq!(d("select ?"), d("select 7"));
    let a = digest(&ok("select 1").statement);
    assert_eq!(a, digest(&ok("SELECT   2").statement));
    assert_ne!(a, digest(&ok("select 1, 2").statement));
}

/// Los encontró `sql_sim`.
#[test]
fn parenthesized_subqueries_and_lists_after_in() {
    assert_eq!(
        norm("select a in ((select b from u limit 1) order by 1) from t"),
        "SELECT (`a` IN ((SELECT `b` FROM `u` LIMIT 1) ORDER BY 1)) FROM `t`"
    );
    assert_eq!(
        norm("select a in ((select 1), 2)"),
        "SELECT (`a` IN ((SELECT 1), 2))"
    );
    assert_eq!(
        norm("select a in ((select 1))"),
        "SELECT (`a` IN (SELECT 1))"
    );
    assert_eq!(ok("select ? in ((select ?), ?)").params, 3);
    assert_eq!(err("select a in ()").code, 1064);
}

/// Un alias o una variable escritos como cadena cumplen las reglas de un nombre: su
/// texto normalizado tiene que poder analizarse.
#[test]
fn string_aliases_are_names() {
    assert_eq!(norm("select 1 as 'a b'"), "SELECT 1 AS `a b`");
    assert_eq!(norm("select @'a b'"), "SELECT @`a b`");
    for sql in ["select 1 as 'a '", "select 1 ''", "select 1 as '\0'"] {
        assert_eq!(err(sql).code, 1166, "{sql}");
    }
    assert_eq!(err("select @'a '").code, 1064);
    assert_eq!(norm("set @'a b' = 1"), "SET @`a b` = 1");
    assert_eq!(err("set @'a ' = 1").code, 1064);
    assert_eq!(err(&format!("select 1 '{}'", "x".repeat(65))).code, 1166);
}

#[test]
fn more_shapes_and_refusals() {
    assert_eq!(norm("(select 1 limit 1)"), "SELECT 1 LIMIT 1");
    assert_eq!(
        norm("select a from t for share nowait"),
        "SELECT `a` FROM `t` FOR SHARE NOWAIT"
    );
    assert_eq!(
        norm(
            "create table t (a int, constraint u unique (a), unique key k (a), constraint c unique key (a))"
        ),
        "CREATE TABLE `t` (`a` INT, UNIQUE KEY `u` (`a`), UNIQUE KEY `k` (`a`), UNIQUE KEY `c` (`a`))"
    );
    for sql in [
        "select 1 from a left join b",
        "replace into t values (1) on duplicate key update a = 1",
        "insert into t (a) set a = 1",
        "create table c (a int references p (id) on delete cascade on delete set null)",
        "create table t (a int collate utf8mb4_0900_bin)",
        "create table t (a int, constraint x key (a))",
    ] {
        assert_eq!(err(sql).code, 1064, "{sql}");
    }
    let d = |sql: &str| digest_text(&ok(sql).statement);
    assert_eq!(
        d("select a is null, b is not null, c = null from t"),
        "SELECT ( `a` IS NULL ) , ( `b` IS NOT NULL ) , ( `c` = ? ) FROM `t`"
    );
}

#[test]
fn a_statement_has_a_maximum_size() {
    let big = " ".repeat(kabi_sql::MAX_STATEMENT + 1);
    assert_eq!(err(&big).code, 1153);
}

/// Hito 12: `KILL`.
#[test]
fn kill_statements() {
    let cases = [
        ("kill 7", "KILL CONNECTION 7", false, 7),
        ("KILL CONNECTION 7", "KILL CONNECTION 7", false, 7),
        ("kill query 12", "KILL QUERY 12", true, 12),
        ("kill query 0;", "KILL QUERY 0", true, 0),
    ];
    for (sql, text, query, id) in cases {
        assert_eq!(norm(sql), text);
        assert_eq!(ok(sql).statement, Statement::Kill { query, id }, "{sql}");
    }
    // Sin número no es una sentencia; con otra cosa que un número, aún no se admite.
    for sql in ["kill", "kill query", "kill connection ;"] {
        assert_eq!(err(sql).code, 1064, "{sql}");
    }
    for sql in [
        "kill @id",
        "kill query connection_id()",
        "kill -1",
        "kill 'x'",
    ] {
        assert_eq!(err(sql).code, 1235, "{sql}");
    }
    // Detrás del número no puede venir nada.
    assert_eq!(err("kill 7 8").code, 1064);
    assert_eq!(err("kill query 7 query").code, 1064);
}
