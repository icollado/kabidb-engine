//! Claves foráneas: definición, comprobación en cada escritura y acciones sobre las
//! hijas, con la semántica y los errores de InnoDB en MySQL 8.4.
//!
//! Los bloqueos son los del `FOR KEY SHARE` de PostgreSQL, no los de InnoDB: la hija
//! bloquea en modo compartido el *valor* de la clave de la madre (en [`KEY_SPACE`]), no
//! la fila madre entera, y la madre lo bloquea en exclusiva al crear, borrar o cambiar
//! ese valor. Un `UPDATE` de la madre que no toca la clave no choca con las hijas, y no
//! hay sesgo de escritura entre una hija que se inserta y su madre que se borra: la
//! segunda espera a la primera y después lee lo último confirmado.

use super::*;

pub(super) fn fk_name_key(schema: &str, fk: &str) -> Vec<u8> {
    let mut k = vec![FK_NAME];
    k.extend_from_slice(schema.as_bytes());
    k.push(0);
    kabi_types::uca::sort_key(fk, &mut k);
    k
}

/// Tipos que dan los mismos bytes de clave para los mismos valores: el mismo tipo,
/// salvo la longitud de `VARCHAR` y `VARBINARY` (los de longitud fija rellenan hasta
/// ella). `TEXT` y `BLOB` no pueden ser clave.
fn compatible(a: ColumnType, b: ColumnType) -> bool {
    use ColumnType::*;
    match (a, b) {
        (Text { .. } | Blob, _) | (_, Text { .. } | Blob) => false,
        (VarChar { collation: x, .. }, VarChar { collation: y, .. }) => x == y,
        (VarBinary { .. }, VarBinary { .. }) => true,
        _ => a == b,
    }
}

/// Valores de la clave foránea en una fila, en el orden de la clave de la madre; `None`
/// si alguno es `NULL` (`MATCH SIMPLE`: la fila no necesita madre).
fn fk_values(fk: &ForeignKey, phys: &[Value]) -> Option<Vec<Value>> {
    let v: Vec<Value> = fk
        .columns
        .iter()
        .map(|&c| phys[c as usize].clone())
        .collect();
    (!v.contains(&Value::Null)).then_some(v)
}

/// Bytes del valor de la clave de `idx` (sin el orden descendente): lo que se bloquea.
fn key_value(idx: &Index, types: &[ColumnType], vals: &[Value]) -> Vec<u8> {
    let mut k = idx.id.to_be_bytes().to_vec();
    for (&(p, _), v) in idx.columns.iter().zip(vals) {
        key::encode(&mut k, types[p as usize], v, false);
    }
    k
}

/// Valores de las columnas de `idx` en una fila.
fn index_values(idx: &Index, phys: &[Value]) -> Vec<Value> {
    idx.columns
        .iter()
        .map(|&(p, _)| phys[p as usize].clone())
        .collect()
}

/// Índice de la hija que empieza por las columnas de la clave foránea (en cualquier
/// orden), con el que se buscan las hijas de una fila madre.
pub(super) fn child_index<'a>(d: &'a TableDef, fk: &ForeignKey) -> Option<&'a Index> {
    let n = fk.columns.len();
    std::iter::once(&d.primary).chain(&d.secondary).find(|i| {
        i.columns.len() >= n && i.columns[..n].iter().all(|(p, _)| fk.columns.contains(p))
    })
}

/// La tabla `id`, que es `d` o la de `other`.
fn pick<'a>(d: &'a TableDef, other: &'a Option<Arc<TableDef>>) -> &'a TableDef {
    other.as_deref().unwrap_or(d)
}

impl<D: Disk> Database<D> {
    /// Definición por identificador, con el bloqueo compartido de metadatos (como
    /// [`Database::table`]).
    pub(super) fn table_by_id(&mut self, txn: TxnId, id: ObjectId) -> Result<Arc<TableDef>> {
        self.lock_meta(txn, id, LockMode::Shared)?;
        let own_ddl = self.ddl.contains(&txn);
        if !own_ddl && let Some(d) = self.cache.get(&id) {
            return Ok(d.clone());
        }
        let d = Arc::new(self.load(txn, id)?.ok_or(DbError::NoSuchTable)?);
        if !own_ddl {
            self.cache.insert(id, d.clone());
        }
        Ok(d)
    }

    /// Bloqueo exclusivo de metadatos y definición actual por identificador.
    pub(super) fn alter_by_id(&mut self, txn: TxnId, id: ObjectId) -> Result<Option<TableDef>> {
        self.lock_meta(txn, id, LockMode::Exclusive)?;
        self.ddl.insert(txn);
        self.load(txn, id)
    }

    /// La tabla madre de una clave foránea nueva, bloqueada en exclusiva (su lista de
    /// hijas cambia).
    pub(super) fn alter_parent(
        &mut self,
        txn: TxnId,
        spec: &ForeignKeySpec,
        fk: &str,
    ) -> Result<TableDef> {
        let missing = || DbError::FkNoParent {
            fk: fk.to_string(),
            table: spec.parent_table.clone(),
        };
        let id = self
            .table_id(txn, &spec.parent_schema, &spec.parent_table)?
            .ok_or_else(missing)?;
        self.alter_by_id(txn, id)?.ok_or_else(missing)
    }

    /// Comprueba una clave foránea nueva de `child` hacia `parent` (que puede ser la
    /// misma tabla).
    pub(super) fn new_foreign_key(
        child: &TableDef,
        parent: &TableDef,
        name: String,
        spec: &ForeignKeySpec,
        txn: TxnId,
    ) -> Result<ForeignKey> {
        check_name(&name)?;
        if spec.columns.is_empty() || spec.columns.len() != spec.parent_columns.len() {
            return Err(DbError::FkWrongDefinition(name));
        }
        let mut cols = Vec::with_capacity(spec.columns.len());
        for c in &spec.columns {
            let p = child
                .column(c)
                .ok_or_else(|| DbError::NoSuchColumn(c.clone()))?;
            if cols.contains(&p) {
                return Err(DbError::DuplicateColumn(c.clone()));
            }
            cols.push(p);
        }
        let mut pcols = Vec::with_capacity(cols.len());
        for c in &spec.parent_columns {
            let p = parent.column(c).ok_or_else(|| DbError::FkNoParentColumn {
                fk: name.clone(),
                column: c.clone(),
            })?;
            if pcols.contains(&p) {
                return Err(DbError::FkWrongDefinition(name));
            }
            pcols.push(p);
        }
        let covers = |i: &Index, n: usize| {
            i.columns.len() >= n
                && i.columns[..n]
                    .iter()
                    .all(|&(p, _)| pcols.contains(&(p as usize)))
        };
        let exact =
            |i: &&Index| i.unique && i.columns.len() == pcols.len() && covers(i, pcols.len());
        let Some(idx) = std::iter::once(&parent.primary)
            .chain(&parent.secondary)
            .find(exact)
        else {
            let any = std::iter::once(&parent.primary)
                .chain(&parent.secondary)
                .any(|i| covers(i, pcols.len()));
            return Err(if any {
                DbError::FkNoUniqueIndex(name)
            } else {
                DbError::FkNoIndex(name)
            });
        };
        // Columnas de la hija en el orden de la clave de la madre.
        let mut columns = Vec::with_capacity(cols.len());
        for &(pp, _) in &idx.columns {
            let j = pcols
                .iter()
                .position(|&x| x == pp as usize)
                .expect("mismas columnas");
            let (cc, pc) = (&child.columns[cols[j]], &parent.columns[pp as usize]);
            if !compatible(cc.ty, pc.ty) {
                return Err(DbError::FkIncompatible {
                    fk: name,
                    column: cc.name.clone(),
                    parent_column: pc.name.clone(),
                });
            }
            columns.push(cols[j] as u16);
        }
        if spec.on_delete == FkAction::SetNull || spec.on_update == FkAction::SetNull {
            if let Some(&c) = columns
                .iter()
                .find(|&&c| !child.columns[c as usize].nullable)
            {
                return Err(DbError::FkSetNullNotNull {
                    fk: name,
                    column: child.columns[c as usize].name.clone(),
                });
            }
        }
        Ok(ForeignKey {
            name,
            columns,
            parent: parent.id,
            parent_index: idx.id,
            on_delete: spec.on_delete,
            on_update: spec.on_update,
            enforced: spec.enforced,
            trusted: false,
            created_by: txn,
        })
    }

    /// Nombres de las claves foráneas nuevas: los dados o `<tabla>_ibfk_<n>`, con `n` uno
    /// más que el mayor generado de la tabla (como MySQL), saltando los del esquema.
    pub(super) fn fk_names(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        specs: &[ForeignKeySpec],
    ) -> Result<Vec<String>> {
        let mut next = d
            .foreign_keys
            .iter()
            .filter_map(|f| generated_ordinal(&d.name, "_ibfk_", &f.name))
            .chain(
                specs
                    .iter()
                    .filter_map(|s| s.name.as_deref())
                    .filter_map(|n| generated_ordinal(&d.name, "_ibfk_", n)),
            )
            .max()
            .unwrap_or(0);
        let mut out: Vec<String> = Vec::with_capacity(specs.len());
        for s in specs {
            let n = match &s.name {
                Some(n) => n.clone(),
                None => loop {
                    next += 1;
                    let n = format!("{}_ibfk_{next}", d.name);
                    let taken = out.iter().any(|o| kabi_types::uca::equal(o, &n))
                        || self
                            .tm
                            .get_latest(txn, CATALOG_ROOT, &fk_name_key(&d.schema, &n))?
                            .is_some();
                    if !taken {
                        break n;
                    }
                },
            };
            // Los de la tabla ya están en el esquema: los rechaza `claim_fk_names`.
            if out.iter().any(|o| kabi_types::uca::equal(o, &n)) {
                return Err(DbError::DuplicateForeignKey(n));
            }
            out.push(n);
        }
        Ok(out)
    }

    /// Bloquea los nombres de claves foráneas en el esquema y comprueba que están libres.
    pub(super) fn claim_fk_names<'a>(
        &mut self,
        txn: TxnId,
        schema: &str,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Result<()> {
        for n in names {
            if self
                .tm
                .get_for_update(txn, CATALOG_ROOT, &fk_name_key(schema, n))?
                .is_some()
            {
                return Err(DbError::DuplicateForeignKey(n.to_string()));
            }
        }
        Ok(())
    }

    pub(super) fn take_fk_names(&mut self, txn: TxnId, d: &TableDef) -> Result<()> {
        for f in &d.foreign_keys {
            self.tm.put(
                txn,
                CATALOG_ROOT,
                &fk_name_key(&d.schema, &f.name),
                &d.id.to_be_bytes(),
            )?;
        }
        Ok(())
    }

    pub(super) fn lock_fk_names(&mut self, txn: TxnId, d: &TableDef) -> Result<()> {
        for f in &d.foreign_keys {
            self.tm
                .get_for_update(txn, CATALOG_ROOT, &fk_name_key(&d.schema, &f.name))?;
        }
        Ok(())
    }

    pub(super) fn release_fk_names(&mut self, txn: TxnId, d: &TableDef) -> Result<()> {
        for f in &d.foreign_keys {
            self.tm
                .delete(txn, CATALOG_ROOT, &fk_name_key(&d.schema, &f.name))?;
        }
        Ok(())
    }

    /// Añade a `parent` (copia de `old`) las hijas de `child` que apuntan a ella, y lo
    /// guarda.
    pub(super) fn add_referrers(
        &mut self,
        txn: TxnId,
        old: &TableDef,
        child: &TableDef,
    ) -> Result<()> {
        let mut new = old.clone();
        for f in child.foreign_keys.iter().filter(|f| f.parent == old.id) {
            new.referenced_by.push(Referrer {
                child: child.id,
                name: f.name.clone(),
            });
        }
        new.referenced_by.sort();
        new.referenced_by.dedup();
        self.save(txn, Some(old), Some(&new))
    }

    /// Quita de `old` las hijas de la tabla `child`, y lo guarda.
    pub(super) fn remove_referrers(
        &mut self,
        txn: TxnId,
        old: &TableDef,
        child: ObjectId,
    ) -> Result<()> {
        let mut new = old.clone();
        new.referenced_by.retain(|r| r.child != child);
        self.save(txn, Some(old), Some(&new))
    }

    /// ¿Existe en `parent` una fila con esos valores en `idx`? En lo último confirmado
    /// (o propio) o en la instantánea.
    pub(super) fn parent_exists(
        &mut self,
        txn: TxnId,
        parent: &TableDef,
        idx: &Index,
        vals: &[Value],
        latest: bool,
    ) -> Result<bool> {
        let types = parent.types();
        let mut k = Vec::new();
        for (&(p, desc), v) in idx.columns.iter().zip(vals) {
            key::encode(&mut k, types[p as usize], v, desc);
        }
        if idx.id == parent.primary.id {
            let row = if latest {
                self.tm.get_latest(txn, idx.root, &k)?
            } else {
                self.tm.get(txn, idx.root, &k)?
            };
            return Ok(row.is_some());
        }
        let end = key::prefix_end(&k);
        if latest {
            let found = self.tm.scan_latest(txn, idx.root, &k, end.as_deref(), 1)?;
            return Ok(!found.is_empty());
        }
        // En la instantánea, un índice secundario puede guardar una entrada que la propia
        // transacción ya no ve: sus escrituras parten de lo último confirmado, así que al
        // borrar la fila quitó las entradas de su versión última, no las de la que ve.
        // Solo cuenta la entrada cuya fila sigue ahí con esos valores.
        let found = self
            .tm
            .scan(txn, idx.root, &k, end.as_deref(), usize::MAX)?;
        let want = key_value(idx, &types, vals);
        for (_, pk) in found {
            if let Some(bytes) = self.tm.get(txn, parent.primary.root, &pk)? {
                let phys = self.physical_of(parent, &bytes)?;
                if key_value(idx, &types, &index_values(idx, &phys)) == want {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Comprueba que una fila hija nueva o cambiada (`old`: sus valores anteriores) tiene
    /// madre en cada clave foránea impuesta cuya clave cambia. Bloquea en modo compartido
    /// el valor de la madre antes de leerla, así que su borrado concurrente espera.
    pub(super) fn check_parents(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        phys: &[Value],
        old: Option<&[Value]>,
    ) -> Result<()> {
        if !self.fk_checks {
            return Ok(());
        }
        for fk in d.foreign_keys.iter().filter(|f| f.enforced) {
            let Some(vals) = fk_values(fk, phys) else {
                continue;
            };
            let other = if fk.parent == d.id {
                None
            } else {
                Some(self.table_by_id(txn, fk.parent)?)
            };
            let p = pick(d, &other);
            let idx = p
                .index_by_id(fk.parent_index)
                .ok_or_else(|| corrupt("índice de la madre de una clave foránea"))?
                .clone();
            let types = p.types();
            let kv = key_value(&idx, &types, &vals);
            if let Some(o) = old
                && fk_values(fk, o).is_some_and(|ov| key_value(&idx, &types, &ov) == kv)
            {
                continue;
            }
            // Una fila que se apunta a sí misma es su propia madre.
            if fk.parent == d.id && key_value(&idx, &types, &index_values(&idx, phys)) == kv {
                continue;
            }
            self.tm.lock_object(txn, KEY_SPACE, &kv, LockMode::Shared)?;
            if !self.parent_exists(txn, p, &idx, &vals, true)? {
                return Err(DbError::NoReferencedRow(fk.name.clone()));
            }
        }
        Ok(())
    }

    /// Bloquea en exclusiva los valores de las claves únicas de una fila de una tabla con
    /// hijas (los que cambian respecto de `other`, si se da): una hija que los busca
    /// espera a que esta transacción termine.
    pub(super) fn lock_own_keys(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        phys: &[Value],
        other: Option<&[Value]>,
    ) -> Result<()> {
        if d.referenced_by.is_empty() {
            return Ok(());
        }
        let types = d.types();
        let keys = std::iter::once(&d.primary)
            .filter(|_| !d.hidden_key())
            .chain(d.secondary.iter().filter(|i| i.unique));
        let mut wanted = Vec::new();
        for idx in keys {
            let vals = index_values(idx, phys);
            if vals.contains(&Value::Null) {
                continue;
            }
            let kv = key_value(idx, &types, &vals);
            if other.is_some_and(|o| key_value(idx, &types, &index_values(idx, o)) == kv) {
                continue;
            }
            wanted.push(kv);
        }
        for kv in wanted {
            self.tm
                .lock_object(txn, KEY_SPACE, &kv, LockMode::Exclusive)?;
        }
        Ok(())
    }

    /// Aplica las acciones de las claves foráneas que apuntan a `d` a las hijas de una
    /// fila madre que se borró (`new` es `None`) o cuya clave cambió. Se llama después de
    /// escribir la madre, dentro de la sentencia, que se deshace entera si algo falla.
    pub(super) fn act_on_children(
        &mut self,
        txn: TxnId,
        d: &TableDef,
        old: &[Value],
        new: Option<&[Value]>,
        depth: usize,
    ) -> Result<()> {
        if !self.fk_checks {
            return Ok(());
        }
        let ptypes = d.types();
        for r in d.referenced_by.clone() {
            let other = if r.child == d.id {
                None
            } else {
                Some(self.table_by_id(txn, r.child)?)
            };
            let c = pick(d, &other);
            let fk = c
                .foreign_keys
                .iter()
                .find(|f| f.name == r.name && f.parent == d.id)
                .ok_or_else(|| corrupt("clave foránea de una hija"))?
                .clone();
            if !fk.enforced {
                continue;
            }
            let idx = d
                .index_by_id(fk.parent_index)
                .ok_or_else(|| corrupt("índice de una clave foránea"))?;
            let old_vals = index_values(idx, old);
            if old_vals.contains(&Value::Null) {
                continue;
            }
            let old_key = key_value(idx, &ptypes, &old_vals);
            let new_vals = new.map(|n| index_values(idx, n));
            if new_vals
                .as_ref()
                .is_some_and(|nv| key_value(idx, &ptypes, nv) == old_key)
            {
                continue;
            }
            let action = if new.is_some() {
                fk.on_update
            } else {
                fk.on_delete
            };
            let ci = child_index(c, &fk)
                .ok_or_else(|| corrupt("índice de una clave foránea en la hija"))?
                .clone();
            let ctypes = c.types();
            let mut prefix = Vec::new();
            for &(p, desc) in &ci.columns[..fk.columns.len()] {
                let j = fk.columns.iter().position(|&x| x == p).expect("columna");
                key::encode(&mut prefix, ctypes[p as usize], &old_vals[j], desc);
            }
            let end = key::prefix_end(&prefix);
            let found = self
                .tm
                .scan_latest(txn, ci.root, &prefix, end.as_deref(), usize::MAX)?;
            let primary = ci.id == c.primary.id;
            let pks: Vec<Vec<u8>> = found
                .into_iter()
                .map(|(k, v)| if primary { k } else { v })
                .collect();
            for pk in pks {
                // Bloqueada la hija, se relee: quien la cambiaba pudo quitarle la clave.
                let Some(bytes) = self.tm.get_for_update(txn, c.primary.root, &pk)? else {
                    continue;
                };
                let phys = self.physical_of(c, &bytes)?;
                let still =
                    fk_values(&fk, &phys).is_some_and(|v| key_value(idx, &ptypes, &v) == old_key);
                if !still {
                    continue;
                }
                match action {
                    FkAction::Restrict | FkAction::NoAction => {
                        return Err(DbError::RowIsReferenced(fk.name.clone()));
                    }
                    FkAction::Cascade if new.is_none() => {
                        self.delete_at(txn, c, &pk, depth + 1)?;
                    }
                    _ => {
                        let mut row = phys.clone();
                        for (j, &col) in fk.columns.iter().enumerate() {
                            row[col as usize] = match action {
                                FkAction::Cascade => new_vals.as_ref().expect("nueva")[j].clone(),
                                FkAction::SetNull => Value::Null,
                                _ => c.columns[col as usize]
                                    .default
                                    .clone()
                                    .unwrap_or(Value::Null),
                            };
                        }
                        // Un `DEFAULT` igual a la clave que desaparece dejaría la hija
                        // huérfana sin que su `update` lo notara (su clave no cambia).
                        if fk_values(&fk, &row)
                            .is_some_and(|v| key_value(idx, &ptypes, &v) == old_key)
                        {
                            return Err(DbError::NoReferencedRow(fk.name.clone()));
                        }
                        self.update_at(txn, c, &pk, &Self::visible_of(c, row), depth + 1)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Comprueba que cada fila de `child` tiene madre por `fk` (en lo último confirmado o
    /// en la instantánea). Falla con 1452 si alguna no la tiene.
    pub(super) fn validate_fk_rows(
        &mut self,
        txn: TxnId,
        child: &TableDef,
        parent: &TableDef,
        fk: &ForeignKey,
        latest: bool,
    ) -> Result<()> {
        let idx = parent
            .index_by_id(fk.parent_index)
            .ok_or_else(|| corrupt("índice de la madre de una clave foránea"))?
            .clone();
        let types = parent.types();
        let mut wanted: BTreeMap<Vec<u8>, Vec<Value>> = BTreeMap::new();
        self.each_row(txn, child, latest, |phys| {
            if let Some(v) = fk_values(fk, phys) {
                wanted.entry(key_value(&idx, &types, &v)).or_insert(v);
            }
            Ok(())
        })?;
        for vals in wanted.into_values() {
            if !self.parent_exists(txn, parent, &idx, &vals, latest)? {
                return Err(DbError::NoReferencedRow(fk.name.clone()));
            }
        }
        Ok(())
    }

    /// Comprobaciones de `verify` para las claves foráneas de las tablas vivas: cada fila
    /// hija bajo una clave fiable tiene madre en la instantánea, y las claves y sus
    /// registros inversos coinciden.
    pub(super) fn verify_foreign_keys(
        &mut self,
        txn: TxnId,
        defs: &BTreeMap<ObjectId, TableDef>,
        report: &mut VerifyReport,
    ) -> Result<()> {
        let mut live = BTreeSet::new();
        for d in defs.values() {
            let v = self
                .tm
                .get(txn, CATALOG_ROOT, &name_key(&d.schema, &d.name))?;
            if v.as_deref() == Some(&d.id.to_be_bytes()[..]) {
                live.insert(d.id);
            }
        }
        for d in defs.values().filter(|d| live.contains(&d.id)) {
            for r in &d.referenced_by {
                let ok = live.contains(&r.child)
                    && defs[&r.child]
                        .foreign_keys
                        .iter()
                        .any(|f| f.name == r.name && f.parent == d.id);
                if !ok {
                    return Err(DbError::Corrupt(format!(
                        "{}: la hija '{}' no tiene la clave foránea que la apunta",
                        d.name, r.name
                    )));
                }
            }
            for fk in &d.foreign_keys {
                let Some(p) = defs.get(&fk.parent).filter(|p| live.contains(&p.id)) else {
                    return Err(DbError::Corrupt(format!(
                        "clave foránea '{}' sin tabla madre viva",
                        fk.name
                    )));
                };
                let listed = p
                    .referenced_by
                    .iter()
                    .any(|r| r.child == d.id && r.name == fk.name);
                if !listed
                    || p.index_by_id(fk.parent_index).is_none()
                    || child_index(d, fk).is_none()
                {
                    return Err(DbError::Corrupt(format!(
                        "clave foránea '{}' sin su registro inverso o sus índices",
                        fk.name
                    )));
                }
                if !fk.trusted {
                    report.untrusted_foreign_keys += 1;
                    continue;
                }
                report.foreign_keys += 1;
                match self.validate_fk_rows(txn, d, p, fk, false) {
                    Err(DbError::NoReferencedRow(_)) => {
                        return Err(DbError::Corrupt(format!(
                            "fila de {} sin madre por la clave foránea fiable '{}'",
                            d.name, fk.name
                        )));
                    }
                    r => r?,
                }
            }
        }
        Ok(())
    }

    /// `ALTER TABLE ... ADD [CONSTRAINT [nombre]] FOREIGN KEY ...`. Crea el índice de la
    /// hija si falta. Con [`Validate::Now`] comprueba las filas existentes (1452 si
    /// alguna no tiene madre); con [`Validate::Later`] la deja no fiable. Devuelve el
    /// nombre.
    pub fn add_foreign_key(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        spec: &ForeignKeySpec,
        validate: Validate,
    ) -> Result<String> {
        let old = self.alter(txn, schema, name)?;
        let key = self.use_schema(txn, schema)?;
        let mut d = old.clone();
        let n = self
            .fk_names(txn, &d, std::slice::from_ref(spec))?
            .pop()
            .expect("un nombre");
        let self_ref = spec.parent_schema == schema && spec.parent_table == name;
        let parent = if self_ref {
            None
        } else {
            Some(self.alter_parent(txn, spec, &n)?)
        };
        let mut fk =
            Self::new_foreign_key(&d, parent.as_ref().unwrap_or(&d), n.clone(), spec, txn)?;
        self.claim_fk_names(txn, schema, [n.as_str()])?;
        if fk.enforced && validate == Validate::Now {
            let p = parent.clone().unwrap_or_else(|| d.clone());
            self.validate_fk_rows(txn, &d, &p, &fk, true)?;
            fk.trusted = true;
        }
        if child_index(&d, &fk).is_none() {
            if fk.name.eq_ignore_ascii_case("PRIMARY") || d.index(&fk.name).is_some() {
                return Err(DbError::DuplicateIndex(fk.name.clone()));
            }
            // Llenarlo exige que la instantánea sea lo último confirmado (como
            // `create_index`).
            let rows = self
                .tm
                .scan_latest(txn, d.primary.root, &[], None, usize::MAX)?;
            if self.tm.scan(txn, d.primary.root, &[], None, usize::MAX)? != rows {
                return Err(DbError::TableDefChanged);
            }
            let cols = fk.columns.iter().map(|&c| (c, false)).collect();
            let idx = self.build_index(txn, &d, key, &fk.name.clone(), false, cols)?;
            d.secondary.push(idx);
        }
        if self_ref {
            d.referenced_by.push(Referrer {
                child: d.id,
                name: n.clone(),
            });
            d.referenced_by.sort();
        }
        d.foreign_keys.push(fk);
        self.save(txn, Some(&old), Some(&d))?;
        if let Some(p) = &parent {
            self.add_referrers(txn, p, &d)?;
        }
        self.tm.put(
            txn,
            CATALOG_ROOT,
            &fk_name_key(schema, &n),
            &d.id.to_be_bytes(),
        )?;
        Ok(n)
    }

    /// `ALTER TABLE ... DROP FOREIGN KEY nombre`. El índice que se creó para ella se
    /// queda, como en MySQL.
    pub fn drop_foreign_key(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        fk: &str,
    ) -> Result<()> {
        let old = self.alter(txn, schema, name)?;
        let mut d = old.clone();
        let i = d
            .foreign_keys
            .iter()
            .position(|f| kabi_types::uca::equal(&f.name, fk))
            .ok_or_else(|| DbError::NoSuchForeignKey(fk.to_string()))?;
        let gone = d.foreign_keys.remove(i);
        let nk = fk_name_key(schema, &gone.name);
        self.tm.get_for_update(txn, CATALOG_ROOT, &nk)?;
        let parent = if gone.parent == d.id {
            None
        } else {
            self.alter_by_id(txn, gone.parent)?
        };
        if gone.parent == d.id {
            d.referenced_by
                .retain(|r| !(r.child == d.id && r.name == gone.name));
        }
        self.save(txn, Some(&old), Some(&d))?;
        if let Some(p) = parent {
            let mut np = p.clone();
            np.referenced_by
                .retain(|r| !(r.child == d.id && r.name == gone.name));
            self.save(txn, Some(&p), Some(&np))?;
        }
        self.tm.delete(txn, CATALOG_ROOT, &nk)?;
        Ok(())
    }

    /// `ALTER TABLE ... ALTER CONSTRAINT nombre [NOT] ENFORCED` de una clave foránea. Al
    /// imponerla se trata como al añadirla; al dejar de imponerla deja de ser fiable.
    pub fn alter_foreign_key(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        fk: &str,
        enforced: bool,
        validate: Validate,
    ) -> Result<()> {
        let old = self.alter(txn, schema, name)?;
        let mut d = old.clone();
        let i = d
            .foreign_keys
            .iter()
            .position(|f| kabi_types::uca::equal(&f.name, fk))
            .ok_or_else(|| DbError::NoSuchForeignKey(fk.to_string()))?;
        if d.foreign_keys[i].enforced == enforced {
            return Ok(());
        }
        if enforced {
            // La madre en exclusiva: nadie la cambia mientras se valida.
            let parent = d.foreign_keys[i].parent;
            let p = if parent == d.id {
                d.clone()
            } else {
                self.alter_by_id(txn, parent)?
                    .ok_or_else(|| corrupt("madre de una clave foránea"))?
            };
            if validate == Validate::Now {
                let f = d.foreign_keys[i].clone();
                self.validate_fk_rows(txn, &d, &p, &f, true)?;
            }
            let f = &mut d.foreign_keys[i];
            f.enforced = true;
            f.trusted = validate == Validate::Now;
            f.created_by = txn;
        } else {
            let f = &mut d.foreign_keys[i];
            f.enforced = false;
            f.trusted = false;
        }
        self.save(txn, Some(&old), Some(&d))
    }

    /// Valida en línea una clave foránea impuesta pero no fiable y la marca fiable, como
    /// [`Database::validate_check`]: recorre la instantánea con los bloqueos compartidos,
    /// sin parar las escrituras (lo escrito después ya se comprobó), o lo último
    /// confirmado si la impuso la misma transacción.
    pub fn validate_foreign_key(
        &mut self,
        txn: TxnId,
        schema: &str,
        name: &str,
        fk: &str,
    ) -> Result<()> {
        let d = self.table(txn, schema, name)?;
        let i = d
            .foreign_keys
            .iter()
            .position(|f| kabi_types::uca::equal(&f.name, fk))
            .ok_or_else(|| DbError::NoSuchForeignKey(fk.to_string()))?;
        let f = d.foreign_keys[i].clone();
        if !f.enforced {
            return Err(DbError::FkNotEnforced(f.name));
        }
        if f.trusted {
            return Ok(());
        }
        let own = f.created_by == txn;
        if !own && !self.tm.sees(txn, f.created_by)? {
            return Err(DbError::TableDefChanged);
        }
        let other = if f.parent == d.id {
            None
        } else {
            Some(self.table_by_id(txn, f.parent)?)
        };
        let p = pick(&d, &other).clone();
        self.validate_fk_rows(txn, &d, &p, &f, own)?;
        let mut new = (*d).clone();
        new.foreign_keys[i].trusted = true;
        self.ddl.insert(txn);
        self.save(txn, Some(&d), Some(&new))
    }
}
