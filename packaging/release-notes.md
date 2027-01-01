Motor de KabiDB (`kabid`) como servicio del sistema. Descarga **un** fichero, el de tu sistema:

| Tu sistema | Fichero |
| --- | --- |
| Mac con Apple Silicon (M1, M2, M3, M4…) | `kabidb-engine-VERSION-macos-arm64.pkg` |
| Windows | `kabidb-engine-VERSION-windows-x64.msi` |
| Ubuntu 22.04 o posterior | `kabidb-engine_VERSION_amd64.deb` |

Aún no van firmados: comprueba la descarga con el fichero `SHA256SUMS`. En macOS, si el
sistema no deja abrir el `.pkg`, haz clic derecho sobre él y elige «Abrir».

## Después de instalar

El paquete instala el programa y su servicio, pero **no crea el nodo**: ni bases de datos
de prueba ni usuarios. El nodo se crea una vez, y en ese momento se enseña la contraseña
de `root`, que no se escribe en ningún fichero. Hasta entonces el servicio no arranca.

**Lo más cómodo:** instala también el cliente de escritorio
(https://github.com/icollado/kabidb/releases), ábrelo y elige «Preparar un servidor en
este equipo». Pide permiso de administrador, crea el nodo, arranca el servicio, te
enseña la contraseña y deja la conexión hecha.

**A mano**, si no quieres el cliente:

**macOS**

```bash
sudo -u _kabidb /usr/local/bin/kabid init --dir /usr/local/var/kabidb
sudo launchctl bootstrap system /Library/LaunchDaemons/com.kabidb.kabid.plist
```

**Ubuntu**

```bash
sudo -u kabidb kabid init --dir /var/lib/kabidb
sudo systemctl enable --now kabid
```

**Windows** (como administrador)

```
kabid init --dir C:\ProgramData\KabiDB
kabid service install --dir C:\ProgramData\KabiDB
```

`init` enseña la contraseña de `root`, la única cuenta al empezar, y la huella del
certificado. Apunta las dos. El servidor escucha en `127.0.0.1:3306`.

Si pierdes la contraseña de `root`, no hace falta borrar nada: con el servicio parado,
`kabid reset-root --dir <carpeta del nodo>` genera otra. El cliente de escritorio lo
hace desde «Preparar un servidor en este equipo».

Para usarlo, instala el cliente de escritorio o conéctate con cualquier cliente de
MySQL 8.4 por TLS. Al actualizar desde una versión anterior, instala encima: los datos
del nodo no se tocan.

**Esta versión cambia el formato de los datos.** Un nodo creado con una versión anterior
no se abre con esta: el servicio no arranca y `kabid.log` dice por qué. Sus datos siguen
intactos y la versión que los escribió los sigue abriendo. Todavía no hay conversión:
para usar esta versión hay que crear el nodo de nuevo en una carpeta vacía (`kabid init`).
