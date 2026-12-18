import argparse
import getpass
import os

from monitor.analizador import AnalizadorSeguridad
from monitor.fuentes import FuenteArchivo, FuenteWazuh
from monitor.reportes import ReporteConsola, ReporteCSV


def main():
    p = argparse.ArgumentParser(description="Monitor de alertas Wazuh (POO)")
    p.add_argument("--demo", action="store_true", help="usar datos de ejemplo")
    p.add_argument("--host", help="IP del servidor Wazuh")
    p.add_argument("--usuario", default="admin")
    p.add_argument("--cantidad", type=int, default=100)
    p.add_argument("--csv", action="store_true", help="también guardar reporte CSV")
    p.add_argument("--guardar-bd", action="store_true", help="también guardar las alertas en MySQL")
    p.add_argument("--bd-usuario", default="root", help="usuario de MySQL")
    args = p.parse_args()

    if args.demo or not args.host:
        ruta = os.path.join(os.path.dirname(__file__), "datos_demo.json")
        fuente = FuenteArchivo(ruta)
        print("(Modo DEMO: usando datos_demo.json)\n")
    else:
        password = getpass.getpass(f"Contraseña de '{args.usuario}': ")
        fuente = FuenteWazuh(args.host, args.usuario, password)

    analizador = AnalizadorSeguridad(fuente)
    analizador.cargar(args.cantidad)

    reportes = [ReporteConsola(analizador)]
    if args.csv:
        reportes.append(ReporteCSV(analizador))
    if args.guardar_bd:
        # Se importa aquí para que sin --guardar-bd no haga falta instalar nada
        try:
            from monitor.base_datos import ReporteMySQL
        except ImportError:
            print("Para usar --guardar-bd instala: pip install mysql-connector-python")
            return
        password_bd = getpass.getpass(f"Contraseña de MySQL ('{args.bd_usuario}'): ")
        reportes.append(ReporteMySQL(analizador, args.bd_usuario, password_bd))

    for r in reportes:
        r.generar()


if __name__ == "__main__":
    main()
