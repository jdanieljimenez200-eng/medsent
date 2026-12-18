import csv
from abc import ABC, abstractmethod


class Reporte(ABC):

    def __init__(self, analizador):
        self.analizador = analizador

    @abstractmethod
    def generar(self):
        ...


class ReporteConsola(Reporte):

    def generar(self):
        an = self.analizador
        linea = "=" * 78
        print(linea)
        print(" REPORTE DE SEGURIDAD - WAZUH SIEM ".center(78, "="))
        print(linea)
        print(f"Alertas analizadas: {len(an.alertas)}")
        print("Agentes:", ", ".join(str(a) for a in an.agentes()) or "ninguno")

        print("\n-- Por severidad --")
        for sev in ("CRÍTICA", "ALTA", "MEDIA", "BAJA"):
            print(f"  {sev:<8} {an.por_severidad().get(sev, 0)}")

        print("\n-- Por categoría --")
        for cat, n in an.por_categoria().most_common():
            print(f"  {cat:<14} {n}")

        fb = an.posibles_fuerza_bruta()
        print("\n-- Posibles ataques de fuerza bruta --")
        if fb:
            for ip, n in fb.items():
                print(f"  ¡ATENCIÓN! {ip} tuvo {n} intentos fallidos")
        else:
            print("  Ninguno detectado")

        print("\n-- Alertas ALTAS y CRÍTICAS --")
        for alerta in an.criticas_y_altas():
            print(" ", alerta)        # usa __str__ -> llama a resumen() de cada subclase

        print("\n-- Todas las alertas --")
        for alerta in an.alertas:
            print(" ", alerta)
        print(linea)


class ReporteCSV(Reporte):

    def __init__(self, analizador, ruta: str = "reporte_alertas.csv"):
        super().__init__(analizador)
        self.ruta = ruta

    def generar(self):
        with open(self.ruta, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f)
            w.writerow(["Fecha", "Agente", "Regla", "Nivel", "Severidad",
                        "Categoría", "Resumen"])
            for a in self.analizador.alertas:
                w.writerow([a.fecha, a.agente.nombre, a.regla_id, a.nivel,
                            a.severidad, a.categoria(), a.resumen()])
        print(f"Reporte CSV guardado en: {self.ruta}")
