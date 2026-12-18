from datetime import datetime

from .modelos import (Agente, AlertaAutenticacion, AlertaGeneral,
                      AlertaIntegridad, AlertaPaquete)


class FabricaAlertas:

    @staticmethod
    def _leer_fecha(texto: str) -> datetime:
        try:
            return datetime.strptime(texto[:19], "%Y-%m-%dT%H:%M:%S")
        except (ValueError, TypeError):
            return datetime.now()

    @classmethod
    def desde_json(cls, js: dict):
        regla = js.get("rule", {})
        ag = js.get("agent", {})
        datos_extra = js.get("data", {})
        grupos = regla.get("groups", [])

        agente = Agente(ag.get("id", "000"), ag.get("name", "desconocido"),
                        ag.get("ip", "desconocida"))

        comunes = dict(
            regla_id=str(regla.get("id", "0")),
            nivel=regla.get("level", 0),
            descripcion=regla.get("description", "Sin descripción"),
            fecha=cls._leer_fecha(js.get("timestamp", "")),
            agente=agente,
            log_original=js.get("full_log", ""),
        )

        if "syscheck" in js:
            sc = js["syscheck"]
            return AlertaIntegridad(ruta_archivo=sc.get("path", "?"),
                                    evento=sc.get("event", "?"), **comunes)

        if "authentication_failed" in grupos or "authentication_success" in grupos \
                or "authentication_failures" in grupos:
            return AlertaAutenticacion(
                usuario=datos_extra.get("dstuser") or datos_extra.get("srcuser", "?"),
                ip_origen=datos_extra.get("srcip", "local"),
                exitoso="authentication_success" in grupos,
                **comunes)

        if "dpkg" in grupos:
            return AlertaPaquete(paquete=datos_extra.get("package", "?"), **comunes)

        return AlertaGeneral(**comunes)
