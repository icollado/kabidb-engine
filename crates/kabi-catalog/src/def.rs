//! Definiciones de tablas, columnas e índices, y su forma guardada en el catálogo.
//!
//! Cada tabla se guarda en varios registros pequeños (cabecera, columnas e índices),
//! como las tablas del diccionario de MySQL 8, en un formato binario con número de
//! versión.

use kabi_expr::{Expr, Typed};
use kabi_storage::PageId;
use kabi_types::{Collation, ColumnType, Date, DateTime, Decimal, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

/// Identificador de tabla o índice. Sale del reloj duradero y nunca se reutiliza.
pub type ObjectId = u64;

/// Una columna física. Las columnas quitadas conservan su posición hasta que la tabla se
/// reconstruya (el `SET UNUSED` de Oracle, las versiones de fila de InnoDB).
#[derive(Debug, Clone, PartialEq)]
pub struct Column {
    /// Nombre. MySQL compara los nombres de columna sin distinguir mayúsculas.
    pub name: String,
    /// Tipo.
    pub ty: ColumnType,
    /// Admite `NULL`.
    pub nullable: bool,
    /// Valor de la cláusula `DEFAULT`, si la hay.
    pub default: Option<Value>,
    /// Valor para las filas escritas antes de que la columna existiera (el valor por
    /// defecto en el momento del `ADD COLUMN` instantáneo). No cambia con un
    /// `ALTER ... SET DEFAULT` posterior.
    pub missing: Value,
    /// Quitada con `DROP COLUMN`: ni se lee ni se escribe.
    pub dropped: bool,
}

/// Un índice: el primario (en clúster, con la fila entera) o uno secundario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    /// Identificador.
    pub id: ObjectId,
    /// Nombre (`PRIMARY` para el primario).
    pub name: String,
    /// Raíz de su B+tree.
    pub root: PageId,
    /// Transacción que lo creó: una instantánea que no la ve no puede leer por él.
    pub created_by: u64,
    /// Único.
    pub unique: bool,
    /// Columnas: posición física y si es descendente. Un primario sin columnas usa un
    /// identificador de fila oculto (el `DB_ROW_ID` de InnoDB).
    pub columns: Vec<(u16, bool)>,
}

/// Restricción `CHECK`. Solo se guarda el árbol serializado; el texto normalizado
/// (`CHECK_CLAUSE` de MySQL) se obtiene imprimiéndolo, así que no hay dos copias que
/// puedan discrepar.
#[derive(Debug, Clone)]
pub struct Check {
    /// Nombre, único en el esquema.
    pub name: String,
    /// Expresión booleana.
    pub expr: Expr,
    /// Impuesta (`ENFORCED`): se comprueba en cada escritura.
    pub enforced: bool,
    /// Fiable: todas las filas la cumplen, porque se validó al imponerla o después. Solo
    /// una impuesta puede ser fiable, y solo una fiable puede usarla el optimizador.
    pub trusted: bool,
    /// Transacción que la impuso por última vez. Una validación en línea necesita una
    /// instantánea que la vea: lo escrito antes lo valida el recorrido y lo escrito
    /// después ya se comprobó al escribirse.
    pub created_by: u64,
    /// Expresión enlazada con las columnas físicas de la tabla.
    pub(crate) compiled: Compiled,
}

impl Check {
    /// Texto normalizado, como el `CHECK_CLAUSE` de `information_schema`.
    pub fn clause(&self) -> String {
        self.expr.to_string()
    }

    /// Expresión enlazada (`None` si la definición no pasó por el catálogo).
    pub fn compiled(&self) -> Option<&Typed> {
        self.compiled.0.as_deref()
    }
}

impl PartialEq for Check {
    fn eq(&self, o: &Self) -> bool {
        // La forma enlazada se deriva de la expresión y de las columnas.
        self.name == o.name
            && self.expr == o.expr
            && self.enforced == o.enforced
            && self.trusted == o.trusted
            && self.created_by == o.created_by
    }
}

/// Forma enlazada de un `CHECK`, compartida entre copias de la definición.
#[derive(Clone, Default)]
pub(crate) struct Compiled(pub(crate) Option<Arc<Typed>>);

impl fmt::Debug for Compiled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "enlazada"
        } else {
            "sin enlazar"
        })
    }
}

/// Definición de una tabla.
#[derive(Debug, Clone, PartialEq)]
pub struct TableDef {
    /// Identificador.
    pub id: ObjectId,
    /// Esquema (base de datos de MySQL).
    pub schema: String,
    /// Nombre.
    pub name: String,
    /// Columnas físicas, incluidas las quitadas, en orden físico.
    pub columns: Vec<Column>,
    /// Índice primario.
    pub primary: Index,
    /// Índices secundarios.
    pub secondary: Vec<Index>,
    /// Restricciones `CHECK`, en el orden en que se definieron (el de evaluación).
    pub checks: Vec<Check>,
}

impl TableDef {
    /// Posiciones físicas de las columnas visibles, en orden.
    pub fn visible(&self) -> impl Iterator<Item = (usize, &Column)> {
        self.columns.iter().enumerate().filter(|(_, c)| !c.dropped)
    }

    /// Número de columnas visibles.
    pub fn width(&self) -> usize {
        self.visible().count()
    }

    /// Posición física de la columna visible `name`.
    pub fn column(&self, name: &str) -> Option<usize> {
        self.visible()
            .find(|(_, c)| c.name.eq_ignore_ascii_case(name))
            .map(|(i, _)| i)
    }

    /// Índice secundario `name`.
    pub fn index(&self, name: &str) -> Option<&Index> {
        self.secondary
            .iter()
            .find(|i| i.name.eq_ignore_ascii_case(name))
    }

    /// `true` si la clave primaria es el identificador de fila oculto.
    pub fn hidden_key(&self) -> bool {
        self.primary.columns.is_empty()
    }

    pub(crate) fn types(&self) -> Vec<ColumnType> {
        self.columns.iter().map(|c| c.ty).collect()
    }

    /// Esquema para enlazar expresiones con las columnas físicas: las quitadas llevan un
    /// nombre vacío, que ninguna expresión puede usar.
    pub(crate) fn expr_schema(&self) -> Vec<(&str, ColumnType)> {
        self.columns
            .iter()
            .map(|c| (if c.dropped { "" } else { c.name.as_str() }, c.ty))
            .collect()
    }

    /// `CHECK` con ese nombre (sin distinguir mayúsculas ni acentos).
    pub fn check(&self, name: &str) -> Option<&Check> {
        self.checks
            .iter()
            .find(|c| kabi_types::uca::equal(&c.name, name))
    }

    /// Enlaza los `CHECK` con las columnas. `None` si alguno no enlaza (corrupción: se
    /// comprobó al crearlo, y sus columnas no se pueden quitar ni cambiar).
    pub(crate) fn compile_checks(&mut self) -> Option<()> {
        let schema = self.expr_schema();
        let mut out = Vec::with_capacity(self.checks.len());
        for c in &self.checks {
            out.push(Arc::new(kabi_expr::bind(&c.expr, &schema[..]).ok()?));
        }
        for (c, t) in self.checks.iter_mut().zip(out) {
            c.compiled = Compiled(Some(t));
        }
        Some(())
    }
}

const FORMAT: u8 = 1;
const DEF: u8 = b'T';
const HEADER: u8 = 0;
const COLUMN: u8 = 1;
const INDEX: u8 = 2;
const CHECK: u8 = 3;

/// Prefijo de todos los registros de la tabla `id` en el catálogo.
pub(crate) fn table_prefix(id: ObjectId) -> Vec<u8> {
    let mut k = vec![DEF];
    k.extend_from_slice(&id.to_be_bytes());
    k
}

/// Prefijo de los registros de todas las tablas.
pub(crate) const ALL_TABLES: u8 = DEF;

/// Registros del catálogo de una tabla, normalizados como el diccionario de MySQL 8
/// (`mysql.tables`, `mysql.columns`, `mysql.indexes`): una cabecera, uno por columna y
/// uno por índice, todos bajo el prefijo de la tabla y cada uno pequeño. Así una tabla
/// con muchas columnas no necesita un registro enorme, y un `ADD COLUMN` escribe uno.
pub(crate) fn records(def: &TableDef) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    let key = |kind: u8, sub: &[u8]| {
        let mut k = table_prefix(def.id);
        k.push(kind);
        k.extend_from_slice(sub);
        k
    };
    let mut h = vec![FORMAT];
    put_str(&mut h, &def.schema);
    put_str(&mut h, &def.name);
    out.insert(key(HEADER, &[]), h);
    for (pos, c) in def.columns.iter().enumerate() {
        let mut w = Vec::new();
        put_str(&mut w, &c.name);
        put_type(&mut w, c.ty);
        let flags = c.nullable as u8 | (c.dropped as u8) << 1 | (c.default.is_some() as u8) << 2;
        w.push(flags);
        if let Some(d) = &c.default {
            put_value(&mut w, d);
        }
        put_value(&mut w, &c.missing);
        out.insert(key(COLUMN, &(pos as u16).to_be_bytes()), w);
    }
    for (primary, i) in
        std::iter::once((true, &def.primary)).chain(def.secondary.iter().map(|i| (false, i)))
    {
        let mut w = vec![primary as u8];
        put_index(&mut w, i);
        out.insert(key(INDEX, &i.id.to_be_bytes()), w);
    }
    for (pos, c) in def.checks.iter().enumerate() {
        let mut w = vec![c.enforced as u8 | (c.trusted as u8) << 1];
        w.extend_from_slice(&c.created_by.to_le_bytes());
        put_str(&mut w, &c.name);
        // Un árbol grande va a páginas de desbordamiento, como cualquier valor.
        w.extend_from_slice(&kabi_expr::encode(&c.expr));
        out.insert(key(CHECK, &(pos as u16).to_be_bytes()), w);
    }
    out
}

/// Lee un `CHECK` de su registro.
fn read_check(blob: &[u8]) -> Option<Check> {
    let mut r = Reader { buf: blob, at: 0 };
    let flags = r.u8()?;
    if flags > 3 || flags == 2 {
        // Fiable sin estar impuesta no existe.
        return None;
    }
    let created_by = r.u64()?;
    let name = r.str()?;
    let expr = kabi_expr::decode(&blob[r.at..]).ok()?;
    Some(Check {
        name,
        expr,
        enforced: flags & 1 != 0,
        trusted: flags & 2 != 0,
        created_by,
        compiled: Compiled::default(),
    })
}

/// Reconstruye una tabla a partir de sus registros en orden de clave (los de
/// [`records`]). `None` si faltan o están corruptos.
pub(crate) fn assemble(recs: &[(Vec<u8>, Vec<u8>)]) -> Option<TableDef> {
    let (first, header) = recs.first()?;
    if first.len() != 10 || first[0] != DEF || first[9] != HEADER {
        return None;
    }
    let id = u64::from_be_bytes(first[1..9].try_into().ok()?);
    let mut r = Reader { buf: header, at: 0 };
    if r.u8()? != FORMAT {
        return None;
    }
    let schema = r.str()?;
    let name = r.str()?;
    r.end()?;
    let mut columns = Vec::new();
    let mut primary = None;
    let mut secondary = Vec::new();
    let mut checks = Vec::new();
    for (k, v) in &recs[1..] {
        if k.len() < 10 || k[..9] != first[..9] {
            return None;
        }
        let mut r = Reader { buf: v, at: 0 };
        match k[9] {
            COLUMN => {
                let pos = u16::from_be_bytes(k.get(10..12)?.try_into().ok()?);
                if pos as usize != columns.len() || k.len() != 12 {
                    return None;
                }
                let name = r.str()?;
                let ty = r.ty()?;
                let flags = r.u8()?;
                let default = if flags & 4 != 0 {
                    Some(r.value()?)
                } else {
                    None
                };
                let missing = r.value()?;
                r.end()?;
                columns.push(Column {
                    name,
                    ty,
                    nullable: flags & 1 != 0,
                    default,
                    missing,
                    dropped: flags & 2 != 0,
                });
            }
            INDEX => {
                let is_primary = r.u8()? != 0;
                let i = r.index()?;
                r.end()?;
                if is_primary {
                    if primary.replace(i).is_some() {
                        return None;
                    }
                } else {
                    secondary.push(i);
                }
            }
            CHECK => {
                let pos = u16::from_be_bytes(k.get(10..12)?.try_into().ok()?);
                if pos as usize != checks.len() || k.len() != 12 {
                    return None;
                }
                checks.push(read_check(v)?);
            }
            _ => return None,
        }
    }
    let primary = primary?;
    let ok = std::iter::once(&primary)
        .chain(&secondary)
        .flat_map(|i| &i.columns)
        .all(|&(p, _)| (p as usize) < columns.len());
    if !ok || columns.is_empty() {
        return None;
    }
    let mut d = TableDef {
        id,
        schema,
        name,
        columns,
        primary,
        secondary,
        checks,
    };
    d.compile_checks()?;
    Some(d)
}

fn put_str(w: &mut Vec<u8>, s: &str) {
    w.extend_from_slice(&(s.len() as u16).to_le_bytes());
    w.extend_from_slice(s.as_bytes());
}

fn put_type(w: &mut Vec<u8>, ty: ColumnType) {
    use ColumnType::*;
    let (tag, a, b): (u8, u16, u16) = match ty {
        TinyInt { unsigned } => (1, unsigned as u16, 0),
        SmallInt { unsigned } => (2, unsigned as u16, 0),
        MediumInt { unsigned } => (3, unsigned as u16, 0),
        Int { unsigned } => (4, unsigned as u16, 0),
        BigInt { unsigned } => (5, unsigned as u16, 0),
        Float => (6, 0, 0),
        Double => (7, 0, 0),
        Char { len, collation } => (8, len, collation.id()),
        VarChar { len, collation } => (9, len, collation.id()),
        Binary { len } => (10, len, 0),
        VarBinary { len } => (11, len, 0),
        Text { collation } => (12, 0, collation.id()),
        Blob => (13, 0, 0),
        Decimal { precision, scale } => (14, precision.into(), scale.into()),
        Date => (15, 0, 0),
        DateTime { fsp } => (16, fsp.into(), 0),
        Timestamp { fsp } => (17, fsp.into(), 0),
        Time { fsp } => (18, fsp.into(), 0),
        Year => (19, 0, 0),
    };
    w.push(tag);
    w.extend_from_slice(&a.to_le_bytes());
    w.extend_from_slice(&b.to_le_bytes());
}

fn put_value(w: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Null => w.push(0),
        Value::Int(n) => {
            w.push(1);
            w.extend_from_slice(&n.to_le_bytes());
        }
        Value::UInt(n) => {
            w.push(2);
            w.extend_from_slice(&n.to_le_bytes());
        }
        Value::Double(x) => {
            w.push(3);
            w.extend_from_slice(&x.to_le_bytes());
        }
        Value::Bytes(b) => {
            w.push(4);
            w.extend_from_slice(&(b.len() as u32).to_le_bytes());
            w.extend_from_slice(b);
        }
        Value::Decimal(d) => {
            w.push(5);
            put_str(w, &d.to_string());
        }
        Value::Date(d) => {
            w.push(6);
            put_date(w, *d);
        }
        Value::DateTime(dt) => {
            w.push(7);
            put_date(w, dt.date);
            w.extend_from_slice(&dt.micros.to_le_bytes());
        }
        Value::Time(n) => {
            w.push(8);
            w.extend_from_slice(&n.to_le_bytes());
        }
        Value::Timestamp(n) => {
            w.push(9);
            w.extend_from_slice(&n.to_le_bytes());
        }
    }
}

fn put_date(w: &mut Vec<u8>, d: Date) {
    w.extend_from_slice(&d.year.to_le_bytes());
    w.push(d.month);
    w.push(d.day);
}

fn put_index(w: &mut Vec<u8>, i: &Index) {
    w.extend_from_slice(&i.id.to_le_bytes());
    put_str(w, &i.name);
    w.extend_from_slice(&i.root.raw().to_le_bytes());
    w.extend_from_slice(&i.created_by.to_le_bytes());
    w.push(i.unique as u8);
    w.extend_from_slice(&(i.columns.len() as u16).to_le_bytes());
    for &(pos, desc) in &i.columns {
        w.extend_from_slice(&pos.to_le_bytes());
        w.push(desc as u8);
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.buf.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(s)
    }
    fn end(&self) -> Option<()> {
        (self.at == self.buf.len()).then_some(())
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn str(&mut self) -> Option<String> {
        let n = self.u16()? as usize;
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
    fn ty(&mut self) -> Option<ColumnType> {
        use ColumnType::*;
        let tag = self.u8()?;
        let a = self.u16()?;
        let b = self.u16()?;
        let unsigned = a != 0;
        let coll = || Collation::from_id(b);
        Some(match tag {
            1 => TinyInt { unsigned },
            2 => SmallInt { unsigned },
            3 => MediumInt { unsigned },
            4 => Int { unsigned },
            5 => BigInt { unsigned },
            6 => Float,
            7 => Double,
            8 => Char {
                len: a,
                collation: coll()?,
            },
            9 => VarChar {
                len: a,
                collation: coll()?,
            },
            10 => Binary { len: a },
            11 => VarBinary { len: a },
            12 => Text { collation: coll()? },
            13 => Blob,
            14 => Decimal {
                precision: u8::try_from(a).ok()?,
                scale: u8::try_from(b).ok()?,
            },
            15 => Date,
            16 => DateTime {
                fsp: u8::try_from(a).ok()?,
            },
            17 => Timestamp {
                fsp: u8::try_from(a).ok()?,
            },
            18 => Time {
                fsp: u8::try_from(a).ok()?,
            },
            19 => Year,
            _ => return None,
        })
        .filter(|t| t.is_valid())
    }
    fn date(&mut self) -> Option<Date> {
        let year = self.u16()?;
        let (month, day) = (self.u8()?, self.u8()?);
        let d = Date { year, month, day };
        (d == Date::ZERO || Date::new(year, month, day).is_some()).then_some(d)
    }
    fn value(&mut self) -> Option<Value> {
        Some(match self.u8()? {
            0 => Value::Null,
            1 => Value::Int(self.u64()? as i64),
            2 => Value::UInt(self.u64()?),
            3 => Value::Double(f64::from_bits(self.u64()?)),
            4 => {
                let n = self.u32()? as usize;
                Value::Bytes(self.take(n)?.to_vec())
            }
            5 => Value::Decimal(Decimal::parse(&self.str()?)?),
            6 => Value::Date(self.date()?),
            7 => Value::DateTime(DateTime {
                date: self.date()?,
                micros: self.u64()?,
            }),
            8 => Value::Time(self.u64()? as i64),
            9 => Value::Timestamp(self.u64()? as i64),
            _ => return None,
        })
    }
    fn index(&mut self) -> Option<Index> {
        let id = self.u64()?;
        let name = self.str()?;
        let root = PageId::from_raw(self.u64()?)?;
        let created_by = self.u64()?;
        let unique = self.u8()? != 0;
        let n = self.u16()?;
        let mut columns = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let pos = self.u16()?;
            let desc = self.u8()? != 0;
            columns.push((pos, desc));
        }
        Some(Index {
            id,
            name,
            root,
            created_by,
            unique,
            columns,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definition_roundtrip() {
        let def = TableDef {
            id: 42,
            schema: "sbtest".into(),
            name: "sbtest1".into(),
            columns: vec![
                Column {
                    name: "id".into(),
                    ty: ColumnType::Int { unsigned: false },
                    nullable: false,
                    default: None,
                    missing: Value::Null,
                    dropped: false,
                },
                Column {
                    name: "c".into(),
                    ty: ColumnType::Char {
                        len: 120,
                        collation: Collation::Utf8mb4Bin,
                    },
                    nullable: false,
                    default: Some(Value::Bytes(Vec::new())),
                    missing: Value::Bytes(b"x".to_vec()),
                    dropped: true,
                },
            ],
            primary: Index {
                id: 43,
                name: "PRIMARY".into(),
                root: PageId::new(0, 7),
                created_by: 40,
                unique: true,
                columns: vec![(0, false)],
            },
            secondary: vec![Index {
                id: 44,
                name: "k_1".into(),
                root: PageId::new(0, 8),
                created_by: 41,
                unique: false,
                columns: vec![(1, true)],
            }],
            checks: vec![
                Check {
                    name: "sbtest1_chk_1".into(),
                    expr: kabi_expr::parse("`id` > 0").unwrap(),
                    enforced: true,
                    trusted: true,
                    created_by: 41,
                    compiled: Compiled::default(),
                },
                // Un árbol que no cabe en una página.
                Check {
                    name: "grande".into(),
                    expr: kabi_expr::parse(&format!(
                        "`id` NOT IN ({})",
                        (0..400)
                            .map(|n| n.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                    .unwrap(),
                    enforced: false,
                    trusted: false,
                    created_by: 0,
                    compiled: Compiled::default(),
                },
            ],
        };
        let recs: Vec<_> = records(&def).into_iter().collect();
        assert_eq!(recs.len(), 1 + 2 + 2 + 2);
        assert!(recs.last().unwrap().1.len() > 1024);
        let back = assemble(&recs).expect("definición");
        assert_eq!(back, def);
        assert!(back.checks.iter().all(|c| c.compiled().is_some()));
        assert_eq!(back.checks[0].clause(), "(`id` > 0)");
        // Un registro truncado no pasa por bueno, y uno ausente nunca da la misma tabla.
        // Solo faltar un índice secundario o el último `CHECK` deja una tabla válida: la
        // misma que si se hubiera quitado.
        for i in 0..recs.len() {
            let mut bad = recs.clone();
            let v = &mut bad[i].1;
            v.pop();
            assert_eq!(assemble(&bad), None, "registro {i} truncado");
            let mut missing = recs.clone();
            missing.remove(i);
            let got = assemble(&missing);
            assert_ne!(got.as_ref(), Some(&def), "registro {i} ausente");
            if i < 4 || i == 5 {
                assert_eq!(got, None, "registro {i} ausente");
            }
        }
        // Fiable sin estar impuesta no existe.
        let mut bad = recs.clone();
        let first_check = recs.iter().position(|(k, _)| k[9] == CHECK).unwrap();
        bad[first_check].1[0] = 2;
        assert_eq!(assemble(&bad), None);
        // Un `CHECK` que no enlaza (columna desconocida) es corrupción.
        let mut odd = def.clone();
        odd.checks[0].expr = kabi_expr::parse("`nada` > 0").unwrap();
        let recs: Vec<_> = records(&odd).into_iter().collect();
        assert_eq!(assemble(&recs), None);
    }
}
