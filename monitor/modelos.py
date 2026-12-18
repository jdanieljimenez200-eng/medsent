from abc import ABC, abstractmethod
from datetime import datetime


class Agente:

    def __init__(self, id_agente: str, nombre: str, ip: str = "desconocida"):
        self.id = id_agente
        self.nombre = nombre
        self.ip = ip

    def __str__(self):
        return f"{self.nombre} (ID {self.id}, IP {self.ip})"

    # Dos agentes son "iguales" si tienen el mismo ID (sirve para agrupar)
    def __eq__(self, otro):
        return isinstance(otro, Agente) and self.id == otro.id

    def __hash__(self):
        return hash(self.id)


class Alerta(ABC):

    def __init__(self, regla_id: str, nivel: int, descripcion: str,
                 fecha: datetime, agente: Agente, log_original: str = ""):
        self.regla_id = regla_id
        self._nivel = None          # atributo protegido (encapsulado)
        self.nivel = nivel          # pasa por el setter -> se valida
        self.descripcion = descripcion
        self.fecha = fecha
        self.agente = agente
        self.log_original = log_original

    @property
    def nivel(self) -> int:
        return self._nivel

    @nivel.setter
    def nivel(self, valor: int):
        valor = int(valor)
        if not 0 <= valor <= 15:   # Wazuh usa niveles del 0 al 15
            raise ValueError(f"Nivel de alerta inválido: {valor}")
        self._nivel = valor

    @property
    def severidad(self) -> str:
        if self._nivel >= 12:
            return "CRÍTICA"
        if self._nivel >= 7:
            return "ALTA"
        if self._nivel >= 4:
            return "MEDIA"
        return "BAJA"

    def es_critica(self) -> bool:
        return self._nivel >= 12

    @abstractmethod
    def categoria(self) -> str:
        ...

    @abstractmethod
    def resumen(self) -> str:
        ...

    def __str__(self):
        hora = self.fecha.strftime("%Y-%m-%d %H:%M:%S")
        return (f"[{hora}] [{self.severidad:<7}] [{self.categoria():<14}] "
                f"{self.agente.nombre}: {self.resumen()}")


class AlertaIntegridad(Alerta):

    def __init__(self, ruta_archivo: str, evento: str, **datos):
        super().__init__(**datos)          # reutiliza el constructor del padre
        self.ruta_archivo = ruta_archivo
        self.evento = evento               # added / modified / deleted

    def categoria(self):
        return "Integridad"

    def resumen(self):
        acciones = {"added": "se CREÓ", "modified": "se MODIFICÓ", "deleted": "se BORRÓ"}
        return f"{acciones.get(self.evento, self.evento)} el archivo {self.ruta_archivo}"


class AlertaAutenticacion(Alerta):

    def __init__(self, usuario: str, ip_origen: str, exitoso: bool, **datos):
        super().__init__(**datos)
        self.usuario = usuario
        self.ip_origen = ip_origen
        self.exitoso = exitoso

    def categoria(self):
        return "Autenticación"

    def resumen(self):
        estado = "Inicio de sesión EXITOSO" if self.exitoso else "Intento FALLIDO"
        return f"{estado} del usuario '{self.usuario}' desde {self.ip_origen}"


class AlertaPaquete(Alerta):

    def __init__(self, paquete: str, **datos):
        super().__init__(**datos)
        self.paquete = paquete

    def categoria(self):
        return "Software"

    def resumen(self):
        return f"{self.descripcion} -> {self.paquete}"


class AlertaGeneral(Alerta):

    def categoria(self):
        return "General"

    def resumen(self):
        return self.descripcion
