# Manual de la base de datos `wazuh_monitor`

## ¿Qué es?

Es una base de datos de MySQL donde se guardan las **alertas de seguridad** que manda Wazuh.
Una alerta es un aviso de algo que pasó en una computadora, por ejemplo:

- Alguien intentó entrar con una contraseña equivocada.
- Alguien borró o cambió un archivo importante.
- Alguien instaló un programa.

En lugar de solo verlas en pantalla, aquí quedan **guardadas** para poder buscarlas y contarlas cuando quieras.

La base se crea **vacía**. Las alertas las va guardando el programa de Python (ver [Guardar desde Python](#guardar-desde-python)).

---

## ¿Cómo la instalo?

1. Abre **MySQL Workbench** y entra a tu conexión.
2. Ve a **File → Open SQL Script** y abre `sql/wazuh_monitor.sql`.
3. Dale al **rayito ⚡** (o presiona `Ctrl + Shift + Enter`).
4. En el panel de la izquierda, en *Schemas*, dale a **refrescar 🔄**. Ya debe aparecer `wazuh_monitor`.

⚠️ Si ya tenías la base, la **borra y la crea de nuevo** desde cero (se pierden las alertas guardadas).

---

## ¿Qué guarda? (las tablas)

| Tabla | ¿Qué guarda? | Ejemplo |
|---|---|---|
| `agentes` | Las computadoras que vigila Wazuh | Debian, IP 192.168.226.131 |
| `reglas` | La lista de reglas de Wazuh. Cada regla es "el tipo de aviso" | 5760 = "sshd: authentication failed." |
| `alertas` | **Todas** las alertas: cuándo pasó, qué tan grave fue, en qué computadora y un resumen en español | 27/10 10:01, nivel 5, Debian, "Intento FALLIDO del usuario 'admin'..." |
| `alerta_integridad` | Detalle extra si la alerta fue de un **archivo** | `/etc/shadow` fue *modified* |
| `alerta_autenticacion` | Detalle extra si la alerta fue de un **inicio de sesión** | usuario `admin` desde `192.168.226.140`, FALLIDO |
| `alerta_paquete` | Detalle extra si la alerta fue de un **programa instalado** | se instaló `nmap` |
| `ips_sospechosas` | IPs que parecen estar atacando. **Se llena sola** con el trigger | `192.168.226.140`, 5 intentos |

### ¿Cómo se conectan?

```
agentes ──┐
          ├──> alertas ──┬──> alerta_integridad      (si es de un archivo)
reglas  ──┘              ├──> alerta_autenticacion   (si es de un login)
                         └──> alerta_paquete         (si es de un programa)
```

- Toda alerta va en `alertas`.
- Si es de un tipo especial, además tiene **una fila** en su tabla de detalle, con el **mismo `id_alerta`**.
- Es lo mismo que en Python: `Alerta` es la clase padre y `AlertaIntegridad`, `AlertaAutenticacion` y `AlertaPaquete` son sus hijas.

### ¿Qué tan grave es una alerta?

Wazuh le pone un **nivel del 0 al 15**. La base lo traduce así:

| Nivel | Severidad |
|---|---|
| 12 a 15 | CRÍTICA |
| 7 a 11 | ALTA |
| 4 a 6 | MEDIA |
| 0 a 3 | BAJA |

---

## Las vistas (consultas ya hechas)

Una vista es una consulta que ya dejamos guardada. Se usa igual que una tabla:

```sql
SELECT * FROM nombre_de_la_vista;
```

| Vista | ¿Qué pregunta responde? |
|---|---|
| `v_alertas_detalle` | ¿Qué alertas hay? (con el nombre de la compu, la descripción y la severidad) |
| `v_alertas_altas` | ¿Cuáles son las más peligrosas? (solo ALTA y CRÍTICA) |
| `v_resumen_severidad` | ¿Cuántas alertas hay de cada severidad? |
| `v_resumen_categoria` | ¿Cuántas hay de cada tipo? (Integridad, Autenticación, Software, General) |
| `v_alertas_por_agente` | ¿Qué computadora tiene más alertas y cuál fue la más grave? |
| `v_fuerza_bruta` | ¿Qué IPs fallaron la contraseña 3 veces o más? |
| `v_archivos_modificados` | ¿Qué archivos se crearon, cambiaron o borraron? |

---

## Lo que hace la base "sola"

### La función `fn_severidad`
Le das un número de nivel y te dice la severidad.
```sql
SELECT fn_severidad(12);   -- CRÍTICA
SELECT fn_severidad(5);    -- MEDIA
```

### El procedimiento `sp_alertas_por_agente`
Te muestra todas las alertas de **una** computadora. Solo le pasas su id (el que le da Wazuh):
```sql
SELECT * FROM agentes;               -- para ver el id de cada computadora
CALL sp_alertas_por_agente('001');   -- alertas de Debian
```

### El trigger `trg_fuerza_bruta`
Un trigger es código que se ejecuta **solo** cuando pasa algo, sin que nadie lo llame.

- Cada vez que se guarda un **login fallido**, cuenta cuántos fallos lleva esa IP.
- Si ya van **3 o más**, apunta esa IP en `ips_sospechosas`.

```sql
SELECT * FROM ips_sospechosas;
```
Nadie inserta nada en esa tabla a mano. Se va llenando sola cuando Python guarda logins fallidos.

---

## Las reglas que pone la base (lo que NO te deja hacer)

| Regla | ¿Qué evita? |
|---|---|
| `CHECK` del nivel | Guardar una alerta con nivel menor que 0 o mayor que 15 (igual que el setter de `nivel` en Python) |
| `CHECK` del evento | Que un archivo tenga un evento distinto de `added`, `modified` o `deleted` |
| Llaves foráneas | Guardar una alerta de una computadora o regla que no existe |
| `ON DELETE CASCADE` | Que quede "basura": si borras una alerta, se borra también su detalle |

Ejemplo: esto da **error** a propósito:
```sql
INSERT INTO alertas (fecha, nivel, categoria, id_agente, id_regla)
VALUES (NOW(), 20, 'General', '001', '501');
-- Error: Check constraint 'chk_nivel' is violated.
```

---

## Guardar desde Python

El programa puede guardar en la base las alertas que va leyendo (de Wazuh o de la demo).

**1. Instala el conector (solo la primera vez):**
```
pip install mysql-connector-python
```

**2. Corre el programa con `--guardar-bd`:**
```
python main.py --demo --guardar-bd
python main.py --host 192.168.226.130 --guardar-bd
```
Te va a pedir la contraseña de MySQL del usuario `root`. Si usas otro usuario, ponlo con `--bd-usuario`:
```
python main.py --demo --guardar-bd --bd-usuario mi_usuario
```

**3. Al final te dice cuántas guardó:**
```
Base de datos: 5 alertas nuevas guardadas (11 ya estaban)
```

¿Qué hace por dentro? (clase `ReporteMySQL` en `monitor/base_datos.py`)
- Si la computadora o la regla no existían, las agrega.
- Guarda la alerta en `alertas` y su detalle en la tabla hija que le toca.
- Si la alerta **ya estaba guardada**, la salta, así que no se repiten aunque lo corras muchas veces.
- Como los logins fallidos se guardan en `alerta_autenticacion`, el **trigger también funciona** con las alertas reales.
- Si algo falla a la mitad, no guarda nada, para que no queden alertas a medias.

La primera vez con `--demo` guarda las 16 alertas de `datos_demo.json`. Si lo vuelves a correr dice "0 alertas nuevas", porque ya estaban.

---

## Para probar rapidito

Después de guardar alertas con Python, copia esto en Workbench y córrelo:

```sql
USE wazuh_monitor;

SELECT * FROM v_resumen_severidad;    -- cuántas hay de cada severidad
SELECT * FROM v_alertas_altas;        -- las peligrosas
SELECT * FROM v_fuerza_bruta;         -- IPs atacando
SELECT * FROM ips_sospechosas;        -- lo que guardó el trigger
CALL sp_alertas_por_agente('001');    -- todo lo que le pasó a Debian
```
