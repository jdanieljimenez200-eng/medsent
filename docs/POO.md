# Monitor de alertas de Wazuh (POO)

Script en Python que lee las alertas del servidor Wazuh del proyecto (las mismas de la pestaña "Events" del dashboard), las convierte en objetos y genera un reporte de seguridad.

## Cómo se corre

Python 3.8 o superior. Sin dependencias externas, salvo para guardar en MySQL.

    python main.py --demo                          # datos de ejemplo, sin VMs
    python main.py --host <IP_WAZUH>               # conectado al servidor Wazuh
    python main.py --host <IP_WAZUH> --csv         # además genera reporte_alertas.csv
    python main.py --host <IP_WAZUH> --guardar-bd  # además guarda en MySQL

En modo real pide la contraseña del usuario del dashboard (no se guarda en el código).

## Estructura

- **Agente**: equipo monitoreado.
- **Alerta** (abstracta) y sus hijas: AlertaIntegridad, AlertaAutenticacion, AlertaPaquete y AlertaGeneral.
- **FabricaAlertas** (patrón Factory): convierte el JSON de Wazuh en el tipo de Alerta correcto.
- **FuenteAlertas** (abstracta): FuenteWazuh y FuenteArchivo.
- **AnalizadorSeguridad**: une una fuente con la lista de alertas y calcula estadísticas.
- **Reporte** (abstracta): ReporteConsola, ReporteCSV y ReporteMySQL.

## Pilares de POO

- **Clases y objetos**: Agente, Alerta y sus hijas (modelos.py).
- **Encapsulamiento**: @property en Alerta.nivel obliga a que el nivel esté entre 0 y 15; credenciales privadas en FuenteWazuh.
- **Abstracción**: Alerta, FuenteAlertas y Reporte usan el módulo ABC.
- **Herencia**: las clases hijas usan super() para inicializar.
- **Polimorfismo**: resumen(), categoria() y generar() cambian según la clase.
- **Composición**: AnalizadorSeguridad contiene una fuente; cada Alerta contiene un Agente.
- **Patrón Factory**: FabricaAlertas.desde_json() evita cadenas de if/else.

## Base de datos

Ver [MANUAL_BD.md](MANUAL_BD.md).
