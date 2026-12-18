//! Las tareas de fondo (hito 8c): checkpoint periódico, purga con retención y
//! recálculo automático de estadísticas.
//!
//! No hay hilos: el servidor llama a [`Maintenance::run`] desde el hilo del motor, entre
//! sentencias, y le dice qué hora es. Así una tarea nunca ve una sentencia a medias, y
//! las pruebas usan un reloj falso.

use kabi_catalog::{AUTO_ANALYZE_MAX_ROWS, AUTO_ANALYZE_MIN};
use kabi_env::Disk;
use kabi_sql::Engine;
use kabi_storage::Lsn;

/// Cada cuánto toca cada tarea, en milisegundos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Entre checkpoints.
    pub checkpoint_every: u64,
    /// Entre purgas.
    pub purge_every: u64,
    /// Entre miradas a los contadores de cambios de las tablas.
    pub analyze_every: u64,
    /// Lo que se conservan las versiones viejas y las tablas de la papelera.
    pub retention: u64,
    /// Recalcular las estadísticas de las tablas que cambian.
    pub auto_analyze: bool,
    /// Filas hasta las que una tabla recalcula sola sus estadísticas.
    pub analyze_max_rows: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            checkpoint_every: 60_000,
            purge_every: 60_000,
            analyze_every: 10_000,
            retention: 24 * 3_600_000,
            auto_analyze: true,
            analyze_max_rows: AUTO_ANALYZE_MAX_ROWS,
        }
    }
}

/// Lo que han hecho las tareas desde que arrancó el servidor.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    /// Checkpoints hechos.
    pub checkpoints: u64,
    /// Checkpoints que no hicieron falta: no se había escrito nada.
    pub idle_checkpoints: u64,
    /// Purgas.
    pub purges: u64,
    /// Tablas eliminadas de la papelera.
    pub purged_tables: u64,
    /// Tablas cuyas estadísticas se recalcularon.
    pub analyzed: u64,
    /// Tareas que fallaron.
    pub errors: u64,
}

/// El planificador de las tareas de fondo.
#[derive(Debug)]
pub struct Maintenance {
    settings: Settings,
    next_checkpoint: u64,
    next_purge: u64,
    next_analyze: u64,
    /// Dónde estaba el log tras el último checkpoint.
    mark: Option<Lsn>,
    counters: Counters,
    /// El último fallo de cada tarea, para no repetirlo en el registro.
    last_error: [Option<String>; 3],
}

impl Maintenance {
    /// Planificador que arranca en el instante `now` (milisegundos de un reloj que no
    /// retrocede): cada tarea toca por primera vez cuando pasa su intervalo.
    pub fn new(settings: Settings, now: u64) -> Self {
        Maintenance {
            settings,
            next_checkpoint: now.saturating_add(settings.checkpoint_every),
            next_purge: now.saturating_add(settings.purge_every),
            next_analyze: now.saturating_add(settings.analyze_every),
            mark: None,
            counters: Counters::default(),
            last_error: [None, None, None],
        }
    }

    /// Lo hecho hasta ahora.
    pub fn counters(&self) -> Counters {
        self.counters
    }

    /// Hace lo que toque en el instante `now` del mismo reloj que [`Maintenance::new`];
    /// `wall_ms` es la hora (milisegundos desde 1970), para la retención. Devuelve las
    /// líneas para el registro: un fallo nuevo, o que una tarea vuelve a funcionar. Un
    /// fallo no para nada: la tarea se reintenta cuando le vuelva a tocar.
    pub fn run<D: Disk>(&mut self, engine: &mut Engine<D>, now: u64, wall_ms: u64) -> Vec<String> {
        let mut log = Vec::new();
        if self.settings.auto_analyze && now >= self.next_analyze {
            self.next_analyze = now.saturating_add(self.settings.analyze_every);
            let r = engine
                .database()
                .auto_analyze(AUTO_ANALYZE_MIN, self.settings.analyze_max_rows);
            let r = r.map(|done| self.counters.analyzed += u64::from(done.is_some()));
            self.note(0, "estadísticas automáticas", r, &mut log);
        }
        if now >= self.next_purge {
            self.next_purge = now.saturating_add(self.settings.purge_every);
            let r = engine.database().purge(wall_ms, self.settings.retention);
            let r = r.map(|report| {
                self.counters.purges += 1;
                self.counters.purged_tables += report.tables as u64;
            });
            self.note(1, "purga", r, &mut log);
        }
        if now >= self.next_checkpoint {
            self.next_checkpoint = now.saturating_add(self.settings.checkpoint_every);
            let store = engine.database().txn_manager().store_mut();
            if self.mark == Some(store.next_lsn()) {
                self.counters.idle_checkpoints += 1;
            } else {
                let r = store.checkpoint().map_err(|e| format!("{e:?}"));
                let at = store.next_lsn();
                let r = r.map(|()| {
                    self.counters.checkpoints += 1;
                    self.mark = Some(at);
                });
                self.note(2, "checkpoint", r, &mut log);
            }
        }
        log
    }

    fn note<E: ToString>(
        &mut self,
        task: usize,
        name: &str,
        result: Result<(), E>,
        log: &mut Vec<String>,
    ) {
        match result {
            Ok(()) => {
                if self.last_error[task].take().is_some() {
                    log.push(format!("{name}: vuelve a funcionar"));
                }
            }
            Err(e) => {
                self.counters.errors += 1;
                let e = e.to_string();
                if self.last_error[task].as_ref() != Some(&e) {
                    log.push(format!("{name}: {e}"));
                    self.last_error[task] = Some(e);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_repeated_failure_is_logged_once() {
        let mut m = Maintenance::new(Settings::default(), 0);
        let mut log = Vec::new();
        m.note(1, "purga", Err("disco lleno"), &mut log);
        m.note(1, "purga", Err("disco lleno"), &mut log);
        // Otra tarea con el mismo fallo es otra línea.
        m.note(2, "checkpoint", Err("disco lleno"), &mut log);
        assert_eq!(log, ["purga: disco lleno", "checkpoint: disco lleno"]);
        m.note(1, "purga", Err("otro fallo"), &mut log);
        m.note(1, "purga", Ok::<(), &str>(()), &mut log);
        m.note(1, "purga", Ok::<(), &str>(()), &mut log);
        assert_eq!(log[2..], ["purga: otro fallo", "purga: vuelve a funcionar"]);
        // Después de funcionar, el mismo fallo de antes vuelve a ser noticia.
        m.note(1, "purga", Err("otro fallo"), &mut log);
        assert_eq!(log.len(), 5);
        assert_eq!(m.counters().errors, 5);
    }
}
