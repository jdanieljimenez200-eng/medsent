<p align="center">
  <img src="docs/img/medsent-logo.png" alt="MedSent" width="220">
</p>

# MedSent — El centinela de datos médicos

Prototipo académico de **detección temprana de amenazas para hospitales y clínicas**: un laboratorio con **Wazuh SIEM**, un **monitor de alertas en Python (POO)** y una **base de datos MySQL** que clasifica las alertas y detecta fuerza bruta de forma automática.

> Proyecto integrador de 3er semestre de Ingeniería en Ciberseguridad (Universidad Amerike, 2026), desarrollado por un equipo de 8 estudiantes. Rol de Jorge Daniel Jiménez Morales: **Sub Project Manager**.

## Visión

MedSent busca atraer a los atacantes hacia un **señuelo (honeypot)** que simula servicios de un hospital, registrar lo que hacen y generar **evidencia forense sellada** (SHA-256 + sello de tiempo RFC 3161) que ayude a demostrar que los expedientes reales de los pacientes no fueron tocados.

## Estado actual

| Componente | Estado |
|---|---|
| Laboratorio Wazuh (servidor + agente Debian en VMware) | ✅ Funcionando |
| Detección de lectura de expedientes sensibles (auditd + regla personalizada 100100) | ✅ Probado |
| Integración Wazuh + VirusTotal con respuesta activa | ✅ Probado |
| Monitor de alertas en Python (POO) | ✅ Funcionando |
| Base de datos MySQL `wazuh_monitor` | ✅ Funcionando |
| Honeypot (servicios SSH/HTTP emulados) | 🚧 En desarrollo |
| Cadena de custodia (SHA-256 + RFC 3161) | 🚧 En desarrollo |

### Prueba con VirusTotal y respuesta activa
Se colocó el archivo de prueba estándar **EICAR** en el agente Debian. Wazuh lo detectó, consultó **VirusTotal (66 motores antivirus lo marcaron como malicioso, nivel 12)** y la **respuesta activa** lo eliminó automáticamente:

| Evento | Regla | Nivel |
|---|---|---|
| Archivo agregado al sistema | 554 | 5 |
| Alerta de VirusTotal: 66 motores detectaron el archivo | 87105 | 12 |
| Respuesta activa `remove-threat.sh` | 657 | 3 |
| Archivo eliminado | 553 | 7 |

## Monitor de alertas (Python)

Lee las alertas del indexador de Wazuh (o de un archivo de demostración), las convierte en objetos y genera reportes en consola, CSV o MySQL. Sin dependencias externas para el modo consola.

```bash
python main.py --demo                       # datos de ejemplo, sin VMs
python main.py --host <IP_WAZUH>            # conectado al servidor Wazuh (pide la contraseña)
python main.py --host <IP_WAZUH> --csv      # además exporta reporte_alertas.csv
python main.py --demo --guardar-bd          # guarda en MySQL (requiere mysql-connector-python)
```

Diseño orientado a objetos: clases abstractas (`Alerta`, `FuenteAlertas`, `Reporte`), herencia y polimorfismo por tipo de alerta (integridad, autenticación, software), encapsulamiento con validación del nivel 0–15 y **patrón Factory** (`FabricaAlertas.desde_json`). Detalle en [docs/POO.md](docs/POO.md).

## Base de datos MySQL

`sql/wazuh_monitor.sql`: 7 tablas, 7 vistas, la función `fn_severidad`, el procedimiento `sp_alertas_por_agente` y el trigger `trg_fuerza_bruta`, que registra en `ips_sospechosas` toda IP con 3 o más inicios de sesión fallidos. Manual en [docs/MANUAL_BD.md](docs/MANUAL_BD.md).

## Estructura

```
├── main.py              # punto de entrada (CLI)
├── monitor/             # modelos, fábrica, fuentes, analizador, reportes, base de datos
├── sql/                 # esquema MySQL wazuh_monitor
├── datos_demo.json      # 16 alertas de ejemplo de laboratorio
└── docs/                # manuales
```

## Seguridad

- Las contraseñas se piden en tiempo de ejecución (`getpass`); el repositorio no contiene credenciales.
- Las IPs del código son de un laboratorio aislado (red NAT privada).
- Proyecto con fines educativos: probar solo en entornos propios y autorizados.
