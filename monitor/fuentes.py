import base64
import json
import ssl
import urllib.request
from abc import ABC, abstractmethod

from .fabrica import FabricaAlertas


class FuenteAlertas(ABC):

    @abstractmethod
    def _obtener_json(self, cantidad: int) -> list:
        pass

    def obtener_alertas(self, cantidad: int = 100) -> list:
        return [FabricaAlertas.desde_json(js) for js in self._obtener_json(cantidad)]


class FuenteArchivo(FuenteAlertas):

    def __init__(self, ruta: str):
        self.ruta = ruta

    def _obtener_json(self, cantidad):
        with open(self.ruta, encoding="utf-8") as f:
            return json.load(f)[:cantidad]


class FuenteWazuh(FuenteAlertas):
    def __init__(self, host: str, usuario: str, password: str, puerto: int = 9200):
        self.host = host
        self.puerto = puerto
        self.__usuario = usuario      # doble guion bajo = muy privado
        self.__password = password    # nadie fuera de la clase puede leerla

    def _cabecera_auth(self) -> str:
        token = base64.b64encode(f"{self.__usuario}:{self.__password}".encode()).decode()
        return f"Basic {token}"

    def _obtener_json(self, cantidad):
        url = f"https://{self.host}:{self.puerto}/wazuh-alerts-*/_search"
        consulta = {
            "size": cantidad,
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": {"match_all": {}},
        }
        peticion = urllib.request.Request(
            url, data=json.dumps(consulta).encode(), method="POST",
            headers={"Content-Type": "application/json",
                     "Authorization": self._cabecera_auth()})

        # Laboratorio: el indexador de Wazuh usa un certificado autofirmado
        contexto = ssl._create_unverified_context()

        with urllib.request.urlopen(peticion, context=contexto, timeout=15) as resp:
            respuesta = json.loads(resp.read().decode())
        return [hit["_source"] for hit in respuesta["hits"]["hits"]]
