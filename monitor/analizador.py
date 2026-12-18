from collections import Counter

from .modelos import AlertaAutenticacion


class AnalizadorSeguridad:

    def __init__(self, fuente):
        self.fuente = fuente
        self.alertas = []

    def cargar(self, cantidad: int = 100):
        self.alertas = self.fuente.obtener_alertas(cantidad)
        return len(self.alertas)

    def por_severidad(self) -> Counter:
        return Counter(a.severidad for a in self.alertas)

    def por_categoria(self) -> Counter:
        return Counter(a.categoria() for a in self.alertas)

    def criticas_y_altas(self) -> list:
        return [a for a in self.alertas if a.nivel >= 7]

    def posibles_fuerza_bruta(self, limite: int = 3) -> dict:
        fallidos = Counter(a.ip_origen for a in self.alertas
                           if isinstance(a, AlertaAutenticacion) and not a.exitoso)
        return {ip: n for ip, n in fallidos.items() if n >= limite}

    def agentes(self) -> set:
        return {a.agente for a in self.alertas}
