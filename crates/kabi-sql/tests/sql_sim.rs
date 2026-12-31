//! Simulación del analizador de sentencias (hito 6a).
//!
//! Cada semilla genera cientos de sentencias al azar, directamente como árbol, con
//! todas las formas que el analizador produce. De cada una comprueba:
//!
//! - **Ida y vuelta.** El texto normalizado se analiza al mismo árbol y al mismo texto.
//! - **Huella.** Cambiar los literales no cambia la huella; el texto de la huella no
//!   contiene ningún literal.
//! - **Textos hostiles.** El texto normalizado con piezas borradas, repetidas,
//!   cambiadas de sitio o sustituidas por ruido da un error con código o una sentencia
//!   cuyo texto normalizado es estable. Nunca un pánico.
//!
//! `KABI_SIM_SEEDS` fija cuántas semillas se prueban (64 por defecto) y `KABI_SIM_SEED`
//! repite una.

use kabi_catalog::FkAction;
use kabi_sim::Rng;
use kabi_sql::ast::*;
use kabi_sql::expr::{BinOp, Func, IsWhat, Lit, STACK_SIZE, UnOp};
use kabi_sql::{digest_text, parse, parse_all};
use kabi_types::{Collation, ColumnType};

const NAMES: [&str; 12] = [
    "a", "b", "c", "t", "u", "pedidos", "Año", "select", "order by", "x`y", "status", "date",
];
const STRINGS: [&str; 8] = ["", "a", "it's", "x\\y", "ñandú", "%_", "a b", "😀"];
const NOISE: [&str; 40] = [
    "(", ")", ",", ";", ".", "?", "@", "@@", "*", "=", "'", "`", "\"", "/*", "*/", "/*!", "--",
    "#", "SELECT", "FROM", "WHERE", "UNION", "JOIN", "ON", "AS", "NOT", "NULL", "IN", "EXISTS",
    "VALUES", "SET", "DEFAULT", "KEY", "CHECK", "ORDER", "BY", "LIMIT", "0x", "1e", "\0",
];

#[derive(Debug, Default)]
struct Totals {
    statements: u64,
    mutants: u64,
    mutants_ok: u64,
    errors: u64,
}

impl Totals {
    fn add(&mut self, o: &Totals) {
        self.statements += o.statements;
        self.mutants += o.mutants;
        self.mutants_ok += o.mutants_ok;
        self.errors += o.errors;
    }
}

struct Sim {
    rng: Rng,
    totals: Totals,
}

impl Sim {
    fn pick<T: Clone>(&mut self, items: &[T]) -> T {
        items[self.rng.below(items.len() as u64) as usize].clone()
    }

    fn name(&mut self) -> String {
        self.pick(&NAMES).to_string()
    }

    fn names(&mut self, max: u64) -> Vec<String> {
        (0..self.rng.range(1, max + 1))
            .map(|_| self.name())
            .collect()
    }

    fn opt<T>(&mut self, p: f64, f: impl FnOnce(&mut Self) -> T) -> Option<T> {
        if self.rng.chance(p) {
            Some(f(self))
        } else {
            None
        }
    }

    fn object(&mut self) -> ObjectName {
        ObjectName {
            schema: self.opt(0.3, Self::name),
            name: self.name(),
        }
    }

    fn lit(&mut self) -> Lit {
        match self.rng.below(6) {
            0 => Lit::Null,
            1 => Lit::Bool(self.rng.chance(0.5)),
            2 | 3 => Lit::Int(self.rng.below(1000) as i64),
            _ => Lit::Str(self.pick(&STRINGS).to_string()),
        }
    }

    fn plain(&mut self, depth: u32) -> PlainExpr {
        if depth == 0 || self.rng.chance(0.3) {
            return if self.rng.chance(0.5) {
                PlainExpr::Lit(self.lit())
            } else {
                PlainExpr::Col(self.name())
            };
        }
        let a = Box::new(self.plain(depth - 1));
        let b = Box::new(self.plain(depth - 1));
        let op = self.pick(&[BinOp::Gt, BinOp::Eq, BinOp::And, BinOp::Add]);
        PlainExpr::Binary(op, a, b)
    }

    fn expr(&mut self, depth: u32) -> Expr {
        if depth == 0 || self.rng.chance(0.25) {
            return match self.rng.below(5) {
                0 | 1 => Expr::Lit(self.lit()),
                2 => Expr::Col(self.name()),
                3 => Expr::Ext(Ext::Column {
                    schema: self.opt(0.2, Self::name),
                    table: self.name(),
                    column: self.name(),
                }),
                _ => Expr::Ext(if self.rng.chance(0.5) {
                    Ext::UserVar(self.name())
                } else {
                    Ext::SysVar {
                        scope: self.pick(&[VarScope::Any, VarScope::Session, VarScope::Global]),
                        name: "sql_mode".to_string(),
                    }
                }),
            };
        }
        let d = depth - 1;
        let b = |s: &mut Self| Box::new(s.expr(d));
        match self.rng.below(12) {
            0..=2 => {
                let op = self.pick(&[
                    BinOp::Add,
                    BinOp::Mul,
                    BinOp::Eq,
                    BinOp::Lt,
                    BinOp::And,
                    BinOp::Or,
                    BinOp::NullSafeEq,
                ]);
                Expr::Binary(op, b(self), b(self))
            }
            3 => Expr::Unary(self.pick(&[UnOp::Not, UnOp::Neg]), b(self)),
            4 => Expr::Is(b(self), IsWhat::Null, self.rng.chance(0.5)),
            5 => {
                let mut list: Vec<Expr> = (0..self.rng.range(1, 4)).map(|_| self.expr(d)).collect();
                // `x IN ((SELECT ...))` es una subconsulta, no una lista de un elemento.
                if matches!(list.as_slice(), [Expr::Ext(Ext::Subquery(_))]) {
                    list.push(Expr::Lit(Lit::Null));
                }
                Expr::In {
                    e: b(self),
                    list,
                    negated: self.rng.chance(0.3),
                }
            }
            6 => Expr::Func(Func::Abs, vec![self.expr(d)]),
            7 => Expr::Case {
                operand: None,
                whens: vec![(self.expr(d), self.expr(d))],
                otherwise: self.opt(0.5, |s| Box::new(s.expr(d))),
            },
            8 => {
                let func = self.pick(&[
                    AggFunc::Count,
                    AggFunc::Sum,
                    AggFunc::Avg,
                    AggFunc::Min,
                    AggFunc::Max,
                ]);
                let arg = if func == AggFunc::Count && self.rng.chance(0.5) {
                    None
                } else {
                    Some(b(self))
                };
                if self.rng.chance(0.3) {
                    // Función de ventana: un agregado o una de las que solo existen así.
                    let (func, args) = if self.rng.chance(0.5) {
                        (WinFunc::Agg(func), arg.into_iter().map(|a| *a).collect())
                    } else {
                        let func = self.pick(&[
                            WinFunc::RowNumber,
                            WinFunc::Rank,
                            WinFunc::DenseRank,
                            WinFunc::PercentRank,
                            WinFunc::CumeDist,
                            WinFunc::Ntile,
                            WinFunc::Lag,
                            WinFunc::Lead,
                            WinFunc::FirstValue,
                            WinFunc::LastValue,
                            WinFunc::NthValue,
                        ]);
                        let (min, max) = func.arity();
                        let n = self.rng.range(min as u64, max as u64 + 1);
                        (func, (0..n).map(|_| self.expr(d)).collect())
                    };
                    let over = if self.rng.chance(0.3) {
                        Over::Named(self.name())
                    } else {
                        Over::Spec(Box::new(self.window(d)))
                    };
                    return Expr::Ext(Ext::Window {
                        func,
                        args,
                        over: Box::new(over),
                    });
                }
                Expr::Ext(Ext::Agg {
                    func,
                    distinct: arg.is_some() && self.rng.chance(0.3),
                    arg,
                })
            }
            9 => Expr::Ext(Ext::Subquery(Box::new(self.query(d)))),
            10 => Expr::Ext(Ext::Exists(Box::new(self.query(d)))),
            _ => Expr::Ext(Ext::InSubquery {
                e: b(self),
                query: Box::new(self.query(d)),
                negated: self.rng.chance(0.3),
            }),
        }
    }

    fn bound(&mut self) -> Bound {
        match self.rng.below(5) {
            0 => Bound::UnboundedPreceding,
            1 => Bound::Preceding(self.count()),
            2 => Bound::CurrentRow,
            3 => Bound::Following(self.count()),
            _ => Bound::UnboundedFollowing,
        }
    }

    fn window(&mut self, depth: u32) -> WindowSpec {
        WindowSpec {
            base: self.opt(0.2, Self::name),
            partition_by: (0..self.rng.below(3)).map(|_| self.expr(depth)).collect(),
            order_by: self.order(depth),
            frame: self.opt(0.4, |s| Frame {
                rows: s.rng.chance(0.5),
                start: s.bound(),
                end: s.bound(),
            }),
        }
    }

    fn order(&mut self, depth: u32) -> Vec<OrderItem> {
        (0..self.rng.below(3))
            .map(|_| OrderItem {
                expr: self.expr(depth),
                desc: self.rng.chance(0.4),
            })
            .collect()
    }

    fn count(&mut self) -> Expr {
        Expr::Lit(Lit::Int(self.rng.below(100) as i64))
    }

    /// `FROM` de un `UPDATE` de varias tablas: nunca una sola tabla sin más.
    fn several(&mut self) -> Vec<TableRef> {
        let mut from: Vec<TableRef> = (0..self.rng.range(1, 3))
            .map(|_| self.table_ref(2))
            .collect();
        if let [TableRef::Table { .. }] = from.as_slice() {
            from.push(self.table_ref(0));
        }
        from
    }

    fn table_ref(&mut self, depth: u32) -> TableRef {
        match self.rng.below(if depth == 0 { 3 } else { 6 }) {
            0..=2 => TableRef::Table {
                name: self.object(),
                alias: self.opt(0.4, Self::name),
            },
            3 => TableRef::Derived {
                query: Box::new(self.query(depth - 1)),
                alias: self.name(),
            },
            _ => {
                let kind = self.pick(&[JoinKind::Inner, JoinKind::Left, JoinKind::Right]);
                let on = match self.rng.below(3) {
                    0 if kind == JoinKind::Inner => JoinOn::None,
                    1 => JoinOn::Using(self.names(2)),
                    _ => JoinOn::On(self.expr(depth - 1)),
                };
                TableRef::Join {
                    left: Box::new(self.table_ref(depth - 1)),
                    right: Box::new(self.table_ref(depth - 1)),
                    kind,
                    on,
                }
            }
        }
    }

    fn select(&mut self, depth: u32) -> Select {
        let items = (0..self.rng.range(1, 4))
            .map(|_| match self.rng.below(8) {
                0 => SelectItem::Star,
                1 => SelectItem::TableStar(self.object()),
                _ => SelectItem::Expr {
                    expr: self.expr(depth),
                    alias: self.opt(0.3, Self::name),
                },
            })
            .collect();
        let from = (0..self.rng.below(3))
            .map(|_| self.table_ref(depth))
            .collect();
        let mut windows: Vec<NamedWindow> = Vec::new();
        if self.rng.chance(0.15) {
            for _ in 0..self.rng.range(1, 3) {
                let name = self.name();
                if windows.iter().all(|w| !w.name.eq_ignore_ascii_case(&name)) {
                    let spec = self.window(depth);
                    windows.push(NamedWindow { name, spec });
                }
            }
        }
        Select {
            distinct: self.rng.chance(0.2),
            items,
            from,
            filter: self.opt(0.5, |s| s.expr(depth)),
            group_by: (0..self.rng.below(2)).map(|_| self.expr(depth)).collect(),
            having: self.opt(0.2, |s| s.expr(depth)),
            windows,
        }
    }

    /// Cuerpo tal como lo deja el analizador: una consulta entre paréntesis solo existe
    /// si tiene orden, límite o bloqueo.
    fn set_expr(&mut self, depth: u32, unions: u32) -> SetExpr {
        if unions > 0 && self.rng.chance(0.25) {
            return SetExpr::Set {
                op: self.pick(&[SetOp::Union, SetOp::Intersect, SetOp::Except]),
                left: Box::new(self.set_expr(depth, unions - 1)),
                right: Box::new(self.set_expr(depth, unions - 1)),
                all: self.rng.chance(0.5),
            };
        }
        if depth > 0 && self.rng.chance(0.1) {
            let mut q = self.query(depth - 1);
            if q.order_by.is_empty() && q.limit.is_none() && q.lock.is_none() {
                q.limit = Some(Limit {
                    count: self.count(),
                    offset: None,
                });
            }
            return SetExpr::Query(Box::new(q));
        }
        SetExpr::Select(Box::new(self.select(depth)))
    }

    fn query(&mut self, depth: u32) -> Query {
        let with = if depth > 0 && self.rng.chance(0.1) {
            let mut ctes: Vec<Cte> = Vec::new();
            for _ in 0..self.rng.range(1, 3) {
                let name = self.name();
                if ctes.iter().any(|c| c.name.eq_ignore_ascii_case(&name)) {
                    continue;
                }
                ctes.push(Cte {
                    name,
                    columns: (0..self.rng.below(3)).map(|_| self.name()).collect(),
                    query: Box::new(self.query(depth - 1)),
                });
            }
            Some(With {
                recursive: self.rng.chance(0.3),
                ctes,
            })
        } else {
            None
        };
        let mut q = Query {
            with,
            body: self.set_expr(depth, 2),
            order_by: self.order(depth),
            limit: self.opt(0.3, |s| Limit {
                count: s.count(),
                offset: s.opt(0.4, Self::count),
            }),
            lock: self.opt(0.1, |s| Lock {
                exclusive: s.rng.chance(0.5),
                wait: s.pick(&[LockWait::Wait, LockWait::NoWait, LockWait::SkipLocked]),
            }),
        };
        // Una consulta entre paréntesis sin nada delante ni detrás es ella misma.
        if q.with.is_none()
            && q.order_by.is_empty()
            && q.limit.is_none()
            && q.lock.is_none()
            && let SetExpr::Query(inner) = q.body
        {
            q = *inner;
        }
        q
    }

    fn data_type(&mut self) -> DataType {
        let coll = |s: &mut Self| {
            s.opt(0.4, |s| {
                s.pick(&[
                    Collation::Utf8mb4Bin,
                    Collation::Utf8mb4AiCi,
                    Collation::Binary,
                ])
            })
        };
        let c = Collation::Utf8mb4AiCi;
        let unsigned = self.rng.chance(0.3);
        let fsp = self.rng.below(7) as u8;
        match self.rng.below(14) {
            0 => DataType {
                ty: ColumnType::TinyInt { unsigned },
                collation: None,
            },
            1 => DataType {
                ty: ColumnType::Int { unsigned },
                collation: None,
            },
            2 => DataType {
                ty: ColumnType::BigInt { unsigned },
                collation: None,
            },
            3 => DataType {
                ty: ColumnType::Double,
                collation: None,
            },
            4 => DataType {
                ty: ColumnType::Char {
                    len: self.rng.range(1, 256) as u16,
                    collation: c,
                },
                collation: coll(self),
            },
            5 | 6 => DataType {
                ty: ColumnType::VarChar {
                    len: self.rng.range(1, 1000) as u16,
                    collation: c,
                },
                collation: coll(self),
            },
            7 => DataType {
                ty: ColumnType::Text { collation: c },
                collation: coll(self),
            },
            8 => DataType {
                ty: ColumnType::Blob,
                collation: None,
            },
            9 => {
                let precision = self.rng.range(1, 66) as u8;
                let scale = self.rng.below(u64::from(precision.min(30)) + 1) as u8;
                DataType {
                    ty: ColumnType::Decimal { precision, scale },
                    collation: None,
                }
            }
            10 => DataType {
                ty: ColumnType::Date,
                collation: None,
            },
            11 => DataType {
                ty: ColumnType::DateTime { fsp },
                collation: None,
            },
            12 => DataType {
                ty: ColumnType::Timestamp { fsp },
                collation: None,
            },
            _ => DataType {
                ty: ColumnType::VarBinary {
                    len: self.rng.range(1, 300) as u16,
                },
                collation: None,
            },
        }
    }

    fn column(&mut self) -> ColumnDef {
        ColumnDef {
            name: self.name(),
            ty: self.data_type(),
            nullable: self.pick(&[None, Some(true), Some(false)]),
            default: self.opt(0.3, |s| s.plain(1)),
            auto_increment: self.rng.chance(0.1),
            comment: self.opt(0.2, |s| s.pick(&STRINGS).to_string()),
        }
    }

    fn key_parts(&mut self) -> Vec<KeyPart> {
        (0..self.rng.range(1, 3))
            .map(|_| KeyPart {
                column: self.name(),
                desc: self.rng.chance(0.3),
            })
            .collect()
    }

    fn constraint(&mut self) -> TableConstraint {
        let action = |s: &mut Self| {
            s.pick(&[
                FkAction::Restrict,
                FkAction::NoAction,
                FkAction::Cascade,
                FkAction::SetNull,
                FkAction::SetDefault,
            ])
        };
        match self.rng.below(4) {
            0 => TableConstraint::PrimaryKey(self.key_parts()),
            1 => TableConstraint::Index {
                name: self.opt(0.6, Self::name),
                unique: self.rng.chance(0.5),
                columns: self.key_parts(),
            },
            2 => TableConstraint::Check {
                name: self.opt(0.5, Self::name),
                expr: self.plain(2),
                enforced: self.rng.chance(0.7),
            },
            _ => TableConstraint::ForeignKey {
                name: self.opt(0.5, Self::name),
                columns: self.names(2),
                parent: self.object(),
                parent_columns: self.names(2),
                on_delete: action(self),
                on_update: action(self),
                enforced: self.rng.chance(0.8),
            },
        }
    }

    fn assigned(&mut self) -> Assigned {
        if self.rng.chance(0.15) {
            Assigned::Default
        } else {
            Assigned::Expr(self.expr(1))
        }
    }

    fn assignments(&mut self) -> Vec<Assignment> {
        (0..self.rng.range(1, 3))
            .map(|_| Assignment {
                column: self.name(),
                value: self.assigned(),
            })
            .collect()
    }

    fn account(&mut self) -> AccountName {
        AccountName {
            user: self.name(),
            host: self
                .pick(&["%", "localhost", "10.0.%", "Host_1"])
                .to_string(),
        }
    }

    fn accounts(&mut self) -> Vec<AccountName> {
        (0..self.rng.range(1, 3)).map(|_| self.account()).collect()
    }

    /// El texto normalizado nunca lleva la contraseña: siempre vuelve como `***`.
    fn secret() -> Secret {
        Secret("***".to_string())
    }

    fn user_options(&mut self) -> UserOptions {
        UserOptions {
            lock: self.opt(0.3, |s| s.rng.chance(0.5)),
            expire: self.rng.chance(0.2),
            max_failures: self.opt(0.3, |s| s.rng.below(256) as u8),
            lock_days: self.opt(0.3, |s| s.opt(0.7, |s| s.rng.below(400) as u32)),
        }
    }

    fn privileges(&mut self) -> Vec<Privilege> {
        (0..self.rng.range(1, 4))
            .map(|_| {
                self.pick(&[
                    Privilege::All,
                    Privilege::Select,
                    Privilege::Insert,
                    Privilege::Update,
                    Privilege::Delete,
                    Privilege::Create,
                    Privilege::Drop,
                    Privilege::Alter,
                    Privilege::Index,
                    Privilege::References,
                    Privilege::CreateUser,
                    Privilege::GrantOption,
                    Privilege::Usage,
                ])
            })
            .collect()
    }

    fn grant_level(&mut self) -> GrantLevel {
        match self.rng.below(4) {
            0 => GrantLevel::Global,
            1 => GrantLevel::CurrentSchema,
            2 => GrantLevel::Schema(self.name()),
            _ => GrantLevel::Table(self.object()),
        }
    }

    fn role_set(&mut self, default: bool) -> RoleSet {
        match self.rng.below(4) {
            0 if default => RoleSet::Default,
            1 => RoleSet::None,
            2 => RoleSet::All,
            _ => RoleSet::Roles(self.accounts()),
        }
    }

    fn statement(&mut self) -> Statement {
        match self.rng.below(22) {
            0..=5 => Statement::Select(self.query(3)),
            6 | 7 => {
                let width = self.rng.below(4);
                let replace = self.rng.chance(0.2);
                let source = if self.rng.chance(0.75) {
                    InsertSource::Values(
                        (0..self.rng.range(1, 4))
                            .map(|_| (0..width).map(|_| self.assigned()).collect())
                            .collect(),
                    )
                } else {
                    InsertSource::Query(Box::new(self.query(1)))
                };
                Statement::Insert(Insert {
                    replace,
                    ignore: self.rng.chance(0.2),
                    table: self.object(),
                    columns: self.opt(0.6, |s| (0..width).map(|_| s.name()).collect()),
                    source,
                    on_duplicate: if !replace && self.rng.chance(0.3) {
                        self.assignments()
                    } else {
                        Vec::new()
                    },
                })
            }
            8 => Statement::Update(Update {
                table: self.object(),
                alias: self.opt(0.3, Self::name),
                set: self.assignments(),
                filter: self.opt(0.7, |s| s.expr(2)),
                order_by: self.order(1),
                limit: self.opt(0.3, Self::count),
            }),
            9 => Statement::Delete(Delete {
                table: self.object(),
                alias: self.opt(0.3, Self::name),
                filter: self.opt(0.7, |s| s.expr(2)),
                order_by: self.order(1),
                limit: self.opt(0.3, Self::count),
            }),
            10 if self.rng.chance(0.4) => {
                let from = self.several();
                if self.rng.chance(0.5) {
                    Statement::UpdateJoin(UpdateJoin {
                        from,
                        set: (0..self.rng.range(1, 3))
                            .map(|_| {
                                let table = self.opt(0.6, Self::name);
                                JoinSet {
                                    schema: if table.is_some() {
                                        self.opt(0.2, Self::name)
                                    } else {
                                        None
                                    },
                                    table,
                                    column: self.name(),
                                    value: self.assigned(),
                                }
                            })
                            .collect(),
                        filter: self.opt(0.7, |s| s.expr(2)),
                    })
                } else {
                    Statement::DeleteJoin(DeleteJoin {
                        targets: (0..self.rng.range(1, 3)).map(|_| self.object()).collect(),
                        from,
                        filter: self.opt(0.7, |s| s.expr(2)),
                    })
                }
            }
            10 | 11 => Statement::CreateTable(CreateTable {
                name: self.object(),
                if_not_exists: self.rng.chance(0.3),
                columns: (0..self.rng.range(1, 5)).map(|_| self.column()).collect(),
                constraints: (0..self.rng.below(4)).map(|_| self.constraint()).collect(),
                options: (0..self.rng.below(3))
                    .map(|_| match self.rng.below(5) {
                        0 => TableOption::Engine("InnoDB".to_string()),
                        1 => TableOption::Collation(Collation::Utf8mb4Bin),
                        2 => TableOption::AutoIncrement(self.rng.below(1000)),
                        3 => TableOption::Comment(self.pick(&STRINGS).to_string()),
                        _ => TableOption::Ignored("ROW_FORMAT".to_string(), "DYNAMIC".to_string()),
                    })
                    .collect(),
            }),
            12 | 13 => Statement::AlterTable {
                table: self.object(),
                actions: (0..self.rng.range(1, 4))
                    .map(|_| match self.rng.below(12) {
                        0 => AlterAction::AddColumn(self.column()),
                        1 => AlterAction::DropColumn(self.name()),
                        2 | 3 => AlterAction::Add {
                            constraint: self.constraint(),
                            validate: self.rng.chance(0.7),
                        },
                        4 => AlterAction::DropIndex(self.name()),
                        5 => AlterAction::DropPrimaryKey,
                        6 => AlterAction::DropForeignKey(self.name()),
                        7 => AlterAction::DropCheck(self.name()),
                        8 => AlterAction::DropConstraint(self.name()),
                        9 => AlterAction::Enforce {
                            name: self.name(),
                            check_only: self.rng.chance(0.5),
                            enforced: self.rng.chance(0.5),
                        },
                        10 => AlterAction::Validate(self.name()),
                        _ => AlterAction::Rename(self.object()),
                    })
                    .collect(),
            },
            14 => Statement::DropTable {
                tables: (0..self.rng.range(1, 3)).map(|_| self.object()).collect(),
                if_exists: self.rng.chance(0.5),
                purge: self.rng.chance(0.3),
            },
            15 => Statement::CreateIndex {
                name: self.name(),
                unique: self.rng.chance(0.5),
                table: self.object(),
                columns: self.key_parts(),
            },
            16 => Statement::Set(
                (0..self.rng.range(1, 3))
                    .map(|_| match self.rng.below(4) {
                        0 => SetItem::SysVar {
                            scope: self.pick(&[VarScope::Session, VarScope::Global]),
                            name: "sql_mode".to_string(),
                            value: self.assigned(),
                        },
                        1 => SetItem::UserVar {
                            name: self.name(),
                            value: self.expr(1),
                        },
                        2 => SetItem::Names(self.pick(&[
                            Collation::Utf8mb4Bin,
                            Collation::Utf8mb4AiCi,
                            Collation::Binary,
                        ])),
                        _ => SetItem::Transaction {
                            scope: self.pick(&[VarScope::Any, VarScope::Session, VarScope::Global]),
                            isolation: Some(self.pick(&[
                                Isolation::ReadCommitted,
                                Isolation::RepeatableRead,
                                Isolation::Serializable,
                                Isolation::ReadUncommitted,
                            ])),
                            read_only: self.pick(&[None, Some(true), Some(false)]),
                        },
                    })
                    .collect(),
            ),
            17 => Statement::Show(match self.rng.below(7) {
                0 => Show::Databases {
                    like: self.opt(0.5, |s| s.pick(&STRINGS).to_string()),
                },
                1 => Show::Tables {
                    schema: self.opt(0.5, Self::name),
                    like: self.opt(0.5, |s| s.pick(&STRINGS).to_string()),
                },
                2 => Show::Columns(self.object()),
                3 => Show::Index(self.object()),
                4 => Show::CreateTable(self.object()),
                5 => Show::Variables {
                    scope: self.pick(&[VarScope::Session, VarScope::Global]),
                    like: self.opt(0.5, |s| s.pick(&STRINGS).to_string()),
                },
                _ => Show::Warnings,
            }),
            18 => Statement::Explain {
                analyze: false,
                format: self.pick(&[ExplainFormat::Tree, ExplainFormat::Json]),
                statement: Box::new(Statement::Select(self.query(1))),
            },
            19 => match self.rng.below(6) {
                0 => Statement::Begin {
                    read_only: self.rng.chance(0.5),
                },
                1 => Statement::Commit,
                2 => Statement::Rollback,
                3 => Statement::Savepoint(self.name()),
                4 => Statement::RollbackTo(self.name()),
                _ => Statement::Release(self.name()),
            },
            20 => match self.rng.below(22) {
                11 => {
                    let role = self.rng.chance(0.3);
                    Statement::CreateUser {
                        role,
                        if_not_exists: self.rng.chance(0.3),
                        users: (0..self.rng.range(1, 3))
                            .map(|_| UserSpec {
                                name: self.account(),
                                password: (!role && self.rng.chance(0.6)).then(Self::secret),
                            })
                            .collect(),
                        options: if role {
                            UserOptions::default()
                        } else {
                            self.user_options()
                        },
                    }
                }
                12 => Statement::AlterUser {
                    if_exists: self.rng.chance(0.3),
                    users: (0..self.rng.range(1, 3))
                        .map(|_| UserSpec {
                            name: self.account(),
                            password: self.rng.chance(0.5).then(Self::secret),
                        })
                        .collect(),
                    options: self.user_options(),
                },
                13 => Statement::DropUser {
                    role: self.rng.chance(0.3),
                    if_exists: self.rng.chance(0.3),
                    users: self.accounts(),
                },
                14 => Statement::SetPassword {
                    user: self.opt(0.5, Self::account),
                    password: Self::secret(),
                },
                15 => Statement::Grant {
                    privs: self.privileges(),
                    level: self.grant_level(),
                    to: self.accounts(),
                },
                16 => Statement::Revoke {
                    privs: self.privileges(),
                    level: self.grant_level(),
                    from: self.accounts(),
                },
                17 => Statement::GrantRole {
                    roles: self.accounts(),
                    to: self.accounts(),
                },
                18 => Statement::RevokeRole {
                    roles: self.accounts(),
                    from: self.accounts(),
                },
                19 => Statement::SetRole(self.role_set(true)),
                20 => Statement::SetDefaultRole {
                    roles: self.role_set(false),
                    to: self.accounts(),
                },
                21 => Statement::Show(Show::Grants(self.opt(0.5, Self::account))),
                5 => Statement::Analyze((0..self.rng.range(1, 3)).map(|_| self.object()).collect()),
                6 => Statement::Prepare {
                    name: self.name(),
                    from: if self.rng.chance(0.5) {
                        PrepareFrom::Text(self.pick(&STRINGS).to_string())
                    } else {
                        PrepareFrom::Var(self.name())
                    },
                },
                7 => Statement::Execute {
                    name: self.name(),
                    using: (0..self.rng.below(3)).map(|_| self.name()).collect(),
                },
                8 => Statement::Deallocate(self.name()),
                9 if self.rng.chance(0.5) => Statement::Kill {
                    query: self.rng.chance(0.5),
                    id: self.rng.below(1 << 20),
                },
                9 => Statement::PurgeRecycleBin,
                10 if self.rng.chance(0.5) => Statement::Show(Show::Processlist {
                    full: self.rng.chance(0.5),
                }),
                10 => Statement::Show(Show::RecycleBin),
                0 => Statement::Flashback {
                    table: self.object(),
                    rename: self.opt(0.5, Self::name),
                },
                1 => Statement::PurgeTable(self.object()),
                2 => Statement::Use(self.name()),
                3 => Statement::DropSchema {
                    name: self.name(),
                    if_exists: self.rng.chance(0.5),
                },
                _ => Statement::CreateSchema {
                    name: self.name(),
                    if_not_exists: self.rng.chance(0.5),
                    collation: self
                        .opt(0.5, |s| s.pick(&[Collation::Utf8mb4Bin, Collation::Binary])),
                },
            },
            _ => Statement::Export(Export {
                schemas: self.names(2),
                target: "oracle:19c".to_string(),
                options: (0..self.rng.below(3))
                    .map(|_| {
                        (
                            "strict".to_string(),
                            self.opt(0.5, |s| s.pick(&STRINGS).to_string()),
                        )
                    })
                    .collect(),
                dry_run: self.rng.chance(0.5),
                datasource: self.opt(0.3, Self::name),
            }),
        }
    }

    /// Estropea `text` por piezas separadas por espacios.
    fn mutate(&mut self, text: &str) -> String {
        let mut parts: Vec<String> = text.split(' ').map(str::to_string).collect();
        for _ in 0..self.rng.range(1, 4) {
            let i = self.rng.below(parts.len() as u64) as usize;
            match self.rng.below(7) {
                0 => {
                    parts.remove(i);
                }
                1 => {
                    let p = parts[i].clone();
                    parts.insert(i, p);
                }
                2 => {
                    let j = self.rng.below(parts.len() as u64) as usize;
                    parts.swap(i, j);
                }
                3 => parts[i] = self.pick(&NOISE).to_string(),
                4 => {
                    let n = self.pick(&NOISE).to_string();
                    parts.insert(i, n);
                }
                5 => {
                    // Corta el texto ahí.
                    parts.truncate(i + 1);
                }
                _ => {
                    // Corta la pieza por un carácter cualquiera.
                    let cut = parts[i].chars().count() / 2;
                    parts[i] = parts[i].chars().take(cut).collect();
                }
            }
            if parts.is_empty() {
                parts.push(String::new());
            }
        }
        parts.join(" ")
    }

    fn check(&mut self, s: &Statement) {
        let text = s.to_string();
        let back = parse(&text).unwrap_or_else(|e| panic!("no se analiza: {e}\n{text}"));
        if &back.statement != s {
            let (a, b) = (format!("{s:?}"), format!("{:?}", back.statement));
            let at = a
                .bytes()
                .zip(b.bytes())
                .position(|(x, y)| x != y)
                .unwrap_or(0);
            let from = at.saturating_sub(200);
            panic!(
                "otro árbol\n{text}\n  generado: …{}\n analizado: …{}",
                a.get(from..(at + 200).min(a.len())).unwrap_or(""),
                b.get(from..(at + 200).min(b.len())).unwrap_or("")
            );
        }
        assert_eq!(back.statement.to_string(), text);
        assert_eq!(back.params, 0);
        self.totals.statements += 1;
        // La huella no lleva literales y no depende de ellos.
        let d = digest_text(s);
        assert!(
            !d.contains('\'') && !d.split(' ').any(|t| t.parse::<u64>().is_ok()),
            "{d}"
        );
        for _ in 0..3 {
            let m = self.mutate(&text);
            self.totals.mutants += 1;
            match parse_all(&m) {
                Err(e) => {
                    assert!(
                        e.code >= 1000 && e.pos <= m.len() && e.line >= 1,
                        "{e:?}\n{m}"
                    );
                    self.totals.errors += 1;
                }
                Ok(all) => {
                    self.totals.mutants_ok += 1;
                    for one in all {
                        let t = one.statement.to_string();
                        let again =
                            parse(&t).unwrap_or_else(|e| panic!("inestable: {e}\n{t}\n{m}"));
                        assert_eq!(again.statement.to_string(), t, "{m}");
                    }
                }
            }
        }
    }

    fn run(mut self) -> Totals {
        for _ in 0..200 {
            let s = self.statement();
            self.check(&s);
        }
        self.totals
    }
}

fn run_seed(seed: u64) -> Totals {
    Sim {
        rng: Rng::new(seed),
        totals: Totals::default(),
    }
    .run()
}

#[test]
fn sql_sim() {
    let seeds: Vec<u64> = match std::env::var("KABI_SIM_SEED") {
        Ok(s) => vec![s.parse().expect("KABI_SIM_SEED numérico")],
        Err(_) => {
            let n = std::env::var("KABI_SIM_SEEDS")
                .map_or(64, |s| s.parse().expect("KABI_SIM_SEEDS numérico"));
            (0..n).collect()
        }
    };
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let previous_hook = std::panic::take_hook();
    if seeds.len() > 1 {
        std::panic::set_hook(Box::new(|_| {}));
    }
    let results: Vec<(Totals, Vec<(u64, String)>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let chunk: Vec<u64> = seeds.iter().copied().skip(t).step_by(threads).collect();
                std::thread::Builder::new()
                    .stack_size(STACK_SIZE)
                    .spawn_scoped(scope, move || {
                        let mut total = Totals::default();
                        let mut failures = Vec::new();
                        for seed in chunk {
                            match std::panic::catch_unwind(|| run_seed(seed)) {
                                Ok(t) => total.add(&t),
                                Err(e) => {
                                    let msg = e
                                        .downcast_ref::<String>()
                                        .cloned()
                                        .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                                        .unwrap_or_default();
                                    failures.push((seed, msg));
                                }
                            }
                        }
                        (total, failures)
                    })
                    .expect("hilo")
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("hilo"))
            .collect()
    });
    std::panic::set_hook(previous_hook);
    let mut total = Totals::default();
    let mut failures = Vec::new();
    for (t, f) in results {
        total.add(&t);
        failures.extend(f);
    }
    failures.sort();
    eprintln!("semillas: {}, {total:?}", seeds.len());
    if let Some((seed, msg)) = failures.first() {
        let msg: String = msg.chars().take(3000).collect();
        panic!(
            "{} de {} semillas fallan; primera: {seed}: {msg}\nrepetir con KABI_SIM_SEED={seed}",
            failures.len(),
            seeds.len()
        );
    }
    if seeds.len() >= 32 {
        assert!(total.statements > 0 && total.errors > 0 && total.mutants_ok > 0);
    }
}
