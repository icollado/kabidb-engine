//! Estadísticas de una tabla para el optimizador: filas y, por columna, nulos, valores
//! distintos y un histograma de igual altura. Ver "Diseño del hito 6d".
//!
//! Los límites de los cubos son claves de índice de la columna (las de
//! [`kabi_types::key`]), recortadas: comparar bytes es comparar valores con la colación
//! de la columna, y una estimación no necesita más. Contienen datos reales, así que se
//! guardan en el catálogo, cifradas como todo lo demás.

use super::{CATALOG_ROOT, Database, DbError, LockMode, Result, Rows, corrupt};
use crate::def::{ObjectId, TableDef};
use kabi_env::Disk;
use kabi_txn::{TxnError, TxnId};
use kabi_types::{ColumnType, Value, key};

/// Estadísticas de una tabla: `H` + identificador. (`T` es el prefijo de las
/// definiciones de tabla.)
const STATS: u8 = b'H';
/// Cubos por histograma, como mucho.
pub const STATS_BUCKETS: usize = 64;
/// Bytes que se guardan del límite de un cubo.
pub const STATS_PREFIX: usize = 32;
const VERSION: u8 = 1;
/// Cambios de fila a partir de los cuales una tabla recalcula sola sus estadísticas, si
/// además son al menos la décima parte de sus filas.
pub const AUTO_ANALYZE_MIN: u64 = 500;
/// Filas hasta las que una tabla recalcula sola sus estadísticas: leerla entera para
/// el motor, así que las mayores esperan a un `ANALYZE TABLE`.
pub const AUTO_ANALYZE_MAX_ROWS: usize = 200_000;

/// Cubo de un histograma: los valores mayores que el límite del anterior y hasta el suyo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bucket {
    /// Clave del mayor valor, recortada a [`STATS_PREFIX`] bytes.
    pub upper: Vec<u8>,
    /// Filas.
    pub rows: u64,
    /// Valores distintos.
    pub distinct: u64,
}

/// Estadísticas de una columna.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnStats {
    /// Posición física de la columna.
    pub column: u16,
    /// Filas con `NULL`.
    pub nulls: u64,
    /// Valores distintos, sin contar `NULL`.
    pub distinct: u64,
    /// Histograma, en orden de clave.
    pub buckets: Vec<Bucket>,
}

/// Estadísticas de una tabla, de cuando se analizó.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableStats {
    /// Filas.
    pub rows: u64,
    /// Una por columna visible.
    pub columns: Vec<ColumnStats>,
}

/// Clave de `v` como valor de una columna de tipo `ty`, recortada como los límites de
/// los cubos.
pub fn stats_key(ty: ColumnType, v: &Value) -> Vec<u8> {
    let mut k = Vec::new();
    key::encode(&mut k, ty, v, false);
    k.truncate(STATS_PREFIX);
    k
}

impl TableStats {
    /// Estadísticas de `rows`, que son todas las filas de la tabla `d`.
    pub fn compute(d: &TableDef, rows: &Rows) -> Result<TableStats> {
        let mut columns = Vec::new();
        for (at, (phys, c)) in d.visible().enumerate() {
            let mut nulls = 0;
            let mut keys = Vec::with_capacity(rows.len());
            for (_, row) in rows {
                match &row[at] {
                    Value::Null => nulls += 1,
                    v => keys.push(stats_key(c.ty, v)),
                }
            }
            let phys = u16::try_from(phys).map_err(|_| corrupt("columnas"))?;
            columns.push(ColumnStats::build(phys, nulls, keys));
        }
        Ok(TableStats {
            rows: rows.len() as u64,
            columns,
        })
    }

    /// Estadísticas de la columna de posición física `column`.
    pub fn column(&self, column: u16) -> Option<&ColumnStats> {
        self.columns.iter().find(|c| c.column == column)
    }
}

impl ColumnStats {
    /// Estadísticas de una columna a partir de las claves de sus valores no nulos.
    fn build(column: u16, nulls: u64, mut keys: Vec<Vec<u8>>) -> ColumnStats {
        keys.sort_unstable();
        let per = keys.len().div_ceil(STATS_BUCKETS).max(1);
        let mut buckets: Vec<Bucket> = Vec::new();
        let mut distinct = 0;
        let mut at = 0;
        while at < keys.len() {
            // Las filas de un mismo valor van siempre al mismo cubo.
            let mut end = at + 1;
            while end < keys.len() && keys[end] == keys[at] {
                end += 1;
            }
            let n = (end - at) as u64;
            distinct += 1;
            match buckets.last_mut() {
                Some(b) if (b.rows as usize) < per => {
                    b.upper.clone_from(&keys[at]);
                    b.rows += n;
                    b.distinct += 1;
                }
                _ => buckets.push(Bucket {
                    upper: keys[at].clone(),
                    rows: n,
                    distinct: 1,
                }),
            }
            at = end;
        }
        ColumnStats {
            column,
            nulls,
            distinct,
            buckets,
        }
    }

    /// Filas sin `NULL`.
    fn present(&self) -> u64 {
        self.buckets.iter().map(|b| b.rows).sum()
    }

    /// Filas que se esperan con la columna igual a un valor: el de clave `key`, o uno
    /// cualquiera si no se conoce.
    pub fn equal(&self, key: Option<&[u8]>) -> f64 {
        match key {
            None if self.distinct == 0 => 0.0,
            None => self.present() as f64 / self.distinct as f64,
            Some(k) => match self.buckets.iter().find(|b| b.upper.as_slice() >= k) {
                Some(b) => b.rows as f64 / b.distinct as f64,
                None => 0.0,
            },
        }
    }

    /// Filas que se esperan con la clave de la columna hasta `key`. Del cubo donde cae
    /// la clave se cuenta la mitad.
    fn upto(&self, key: &[u8]) -> f64 {
        let mut n = 0.0;
        for b in &self.buckets {
            if b.upper.as_slice() < key {
                n += b.rows as f64;
            } else {
                n += b.rows as f64 / 2.0;
                break;
            }
        }
        n
    }

    /// Filas que se esperan con la columna entre dos claves (sin límite si falta).
    pub fn between(&self, lo: Option<&[u8]>, hi: Option<&[u8]>) -> f64 {
        let top = hi.map_or(self.present() as f64, |k| self.upto(k));
        let bottom = lo.map_or(0.0, |k| self.upto(k));
        // Dos límites en el mismo cubo: una parte de él.
        if lo.is_some() && hi.is_some() && top <= bottom {
            return self.equal(lo);
        }
        (top - bottom).max(0.0)
    }
}

fn record_key(id: ObjectId) -> Vec<u8> {
    let mut k = vec![STATS];
    k.extend_from_slice(&id.to_be_bytes());
    k
}

fn encode(s: &TableStats) -> Vec<u8> {
    let mut out = vec![VERSION];
    out.extend_from_slice(&s.rows.to_be_bytes());
    out.extend_from_slice(&(s.columns.len() as u16).to_be_bytes());
    for c in &s.columns {
        out.extend_from_slice(&c.column.to_be_bytes());
        out.extend_from_slice(&c.nulls.to_be_bytes());
        out.extend_from_slice(&c.distinct.to_be_bytes());
        out.extend_from_slice(&(c.buckets.len() as u16).to_be_bytes());
        for b in &c.buckets {
            out.push(b.upper.len() as u8);
            out.extend_from_slice(&b.upper);
            out.extend_from_slice(&b.rows.to_be_bytes());
            out.extend_from_slice(&b.distinct.to_be_bytes());
        }
    }
    out
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(corrupt("estadísticas"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8")))
    }
}

fn decode(bytes: &[u8]) -> Result<TableStats> {
    let mut r = Reader(bytes);
    if r.take(1)? != [VERSION] {
        return Err(corrupt("estadísticas"));
    }
    let rows = r.u64()?;
    let ncols = r.u16()?;
    let mut columns = Vec::new();
    for _ in 0..ncols {
        let column = r.u16()?;
        let nulls = r.u64()?;
        let distinct = r.u64()?;
        let nb = usize::from(r.u16()?);
        if nb > STATS_BUCKETS {
            return Err(corrupt("estadísticas"));
        }
        let mut buckets = Vec::with_capacity(nb);
        for _ in 0..nb {
            let len = usize::from(r.take(1)?[0]);
            if len > STATS_PREFIX {
                return Err(corrupt("estadísticas"));
            }
            let upper = r.take(len)?.to_vec();
            let rows = r.u64()?;
            let distinct = r.u64()?;
            // Un cubo vacío no existe, y `equal` divide por sus distintos.
            if distinct == 0 || distinct > rows {
                return Err(corrupt("estadísticas"));
            }
            buckets.push(Bucket {
                upper,
                rows,
                distinct,
            });
        }
        columns.push(ColumnStats {
            column,
            nulls,
            distinct,
            buckets,
        });
    }
    if !r.0.is_empty() {
        return Err(corrupt("estadísticas"));
    }
    Ok(TableStats { rows, columns })
}

impl<D: Disk> Database<D> {
    /// `ANALYZE TABLE`: lee la tabla que ve `txn`, calcula sus estadísticas y las
    /// guarda dentro de la transacción.
    pub fn analyze(&mut self, txn: TxnId, d: &TableDef) -> Result<TableStats> {
        let rows = self.scan(txn, d, &[], &[], usize::MAX)?;
        self.save_stats(txn, d, &rows)
    }

    fn save_stats(&mut self, txn: TxnId, d: &TableDef, rows: &Rows) -> Result<TableStats> {
        let stats = TableStats::compute(d, rows)?;
        self.tm
            .put(txn, CATALOG_ROOT, &record_key(d.id), &encode(&stats))?;
        self.mods.remove(&d.id);
        self.too_big.remove(&d.id);
        Ok(stats)
    }

    /// Cambios de fila apuntados en la tabla desde su último `ANALYZE`.
    pub fn modifications(&self, id: ObjectId) -> u64 {
        self.mods.get(&id).copied().unwrap_or(0)
    }

    /// Recalcula las estadísticas de una tabla, como mucho: la que más ha cambiado de
    /// las que lo necesitan (cambios por al menos `min_changes` filas, que en el servidor
    /// son [`AUTO_ANALYZE_MIN`], y la décima parte de las que tenía). Devuelve su esquema y su nombre. Va en una transacción
    /// propia y no espera: una tabla con un DDL en curso queda para otra vez. Una tabla
    /// de más de `max_rows` filas no se lee entera: queda para un `ANALYZE TABLE`.
    pub fn auto_analyze(
        &mut self,
        min_changes: u64,
        max_rows: usize,
    ) -> Result<Option<(String, String)>> {
        let mut due: Vec<(u64, ObjectId)> = self
            .mods
            .iter()
            .filter(|(id, n)| **n >= min_changes && !self.too_big.contains(id))
            .map(|(id, n)| (*n, *id))
            .collect();
        due.sort_by(|a, b| b.cmp(a));
        for (changed, id) in due {
            let txn = self.tm.begin()?;
            match self.auto_analyze_one(txn, id, changed, max_rows) {
                Ok(Some(name)) => {
                    self.commit(txn)?;
                    return Ok(Some(name));
                }
                Ok(None) | Err(DbError::Txn(TxnError::Wait(_))) => self.rollback(txn)?,
                Err(e) => {
                    if self.tm.read_ts(txn).is_some() {
                        let _ = self.rollback(txn);
                    }
                    return Err(e);
                }
            }
        }
        Ok(None)
    }

    fn auto_analyze_one(
        &mut self,
        txn: TxnId,
        id: ObjectId,
        changed: u64,
        max_rows: usize,
    ) -> Result<Option<(String, String)>> {
        self.lock_meta(txn, id, LockMode::Shared)?;
        let Some(d) = self.load(txn, id)? else {
            // Ya no existe (su creación se deshizo, por ejemplo).
            self.mods.remove(&id);
            return Ok(None);
        };
        if let Some(old) = self.table_stats(txn, &d)?
            && changed < old.rows / 10
        {
            return Ok(None);
        }
        let rows = self.scan(txn, &d, &[], &[], max_rows.saturating_add(1))?;
        if rows.len() > max_rows {
            self.too_big.insert(id);
            return Ok(None);
        }
        self.save_stats(txn, &d, &rows)?;
        Ok(Some((d.schema.clone(), d.name.clone())))
    }

    /// Estadísticas de la tabla que ve `txn`, si se ha analizado.
    pub fn table_stats(&mut self, txn: TxnId, d: &TableDef) -> Result<Option<TableStats>> {
        match self.tm.get(txn, CATALOG_ROOT, &record_key(d.id))? {
            None => Ok(None),
            Some(bytes) => Ok(Some(decode(&bytes)?)),
        }
    }

    /// Borra las estadísticas de una tabla que se elimina.
    pub(super) fn drop_stats(&mut self, txn: TxnId, id: ObjectId) -> Result<()> {
        let k = record_key(id);
        if self.tm.get_for_update(txn, CATALOG_ROOT, &k)?.is_some() {
            self.tm.delete(txn, CATALOG_ROOT, &k)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(vals: &[u8]) -> Vec<Vec<u8>> {
        vals.iter().map(|v| vec![*v]).collect()
    }

    #[test]
    fn histogram_counts_and_round_trip() {
        // 200 filas: el valor 7 cien veces, y cien valores distintos.
        let mut vals = vec![7u8; 100];
        vals.extend(100..200u8);
        let c = ColumnStats::build(3, 5, keys(&vals));
        assert_eq!((c.column, c.nulls, c.distinct), (3, 5, 101));
        assert_eq!(c.present(), 200);
        assert!(c.buckets.len() <= STATS_BUCKETS);
        // El valor repetido llena su cubo él solo.
        assert_eq!(
            c.buckets[0],
            Bucket {
                upper: vec![7],
                rows: 100,
                distinct: 1
            }
        );
        assert_eq!(c.equal(Some(&[7])), 100.0);
        assert_eq!(c.equal(Some(&[150])), 1.0);
        assert_eq!(c.equal(Some(&[250])), 0.0);
        assert!((c.equal(None) - 200.0 / 101.0).abs() < 1e-9);
        // Rangos: todo, nada por encima, y la mitad de arriba más o menos.
        assert_eq!(c.between(None, None), 200.0);
        assert_eq!(c.between(Some(&[250]), None), 0.0);
        let upper = c.between(Some(&[150]), None);
        assert!((45.0..=55.0).contains(&upper), "{upper}");
        let low = c.between(None, Some(&[150]));
        assert!((145.0..=155.0).contains(&low), "{low}");
        let s = TableStats {
            rows: 205,
            columns: vec![c],
        };
        assert_eq!(decode(&encode(&s)).unwrap(), s);
        assert!(s.column(3).is_some() && s.column(4).is_none());
    }

    #[test]
    fn empty_column_and_corrupt_records() {
        let c = ColumnStats::build(0, 4, Vec::new());
        assert_eq!((c.distinct, c.buckets.len()), (0, 0));
        assert_eq!(c.equal(None), 0.0);
        assert_eq!(c.between(None, None), 0.0);
        let s = TableStats {
            rows: 4,
            columns: vec![ColumnStats::build(0, 0, keys(&[1, 2, 2]))],
        };
        let good = encode(&s);
        assert_eq!(decode(&good).unwrap(), s);
        // Recortado, con bytes de más, de otra versión o con un cubo imposible.
        assert!(decode(&good[..good.len() - 1]).is_err());
        let mut long = good.clone();
        long.push(0);
        assert!(decode(&long).is_err());
        let mut version = good.clone();
        version[0] = 2;
        assert!(decode(&version).is_err());
        let bucket = Bucket {
            upper: vec![1],
            rows: 1,
            distinct: 1,
        };
        let mut many = s.clone();
        many.columns[0].buckets = vec![bucket; STATS_BUCKETS + 1];
        assert!(decode(&encode(&many)).is_err());
        many.columns[0].buckets.pop();
        assert!(decode(&encode(&many)).is_ok());
        let mut zero = good.clone();
        let n = zero.len();
        zero[n - 8..].fill(0);
        assert!(decode(&zero).is_err());
    }
}
