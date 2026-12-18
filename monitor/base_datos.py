import mysql.connector

from .modelos import AlertaAutenticacion, AlertaIntegridad, AlertaPaquete
from .reportes import Reporte


class ReporteMySQL(Reporte):

    def __init__(self, analizador, usuario: str, password: str,
                 host: str = "localhost", puerto: int = 3306, base: str = "wazuh_monitor"):
        super().__init__(analizador)
        self.host = host
        self.puerto = puerto
        self.base = base
        self.__usuario = usuario      # privados, igual que en FuenteWazuh
        self.__password = password

    def generar(self):
        conexion = mysql.connector.connect(host=self.host, port=self.puerto, user=self.__usuario,
                                           password=self.__password, database=self.base)
        cursor = conexion.cursor()
        nuevas = 0
        try:
            for alerta in self.analizador.alertas:
                if self._guardar(cursor, alerta):
                    nuevas += 1
            conexion.commit()       # se guardan todas juntas
        except mysql.connector.Error:
            conexion.rollback()     # si algo falla no se guarda nada
            raise
        finally:
            cursor.close()
            conexion.close()

        repetidas = len(self.analizador.alertas) - nuevas
        print(f"Base de datos: {nuevas} alertas nuevas guardadas ({repetidas} ya estaban)")

    def _guardar(self, cursor, a) -> bool:
        # Si ya estaba guardada (misma fecha, agente, regla y resumen) no la repetimos
        cursor.execute("SELECT id_alerta FROM alertas "
                       "WHERE fecha = %s AND id_agente = %s AND id_regla = %s AND resumen = %s",
                       (a.fecha, a.agente.id, a.regla_id, a.resumen()))
        if cursor.fetchall():
            return False

        # El agente y la regla se agregan solo si todavia no existen
        cursor.execute("INSERT IGNORE INTO agentes (id_agente, nombre, ip) VALUES (%s, %s, %s)",
                       (a.agente.id, a.agente.nombre, a.agente.ip))
        cursor.execute("INSERT IGNORE INTO reglas (id_regla, descripcion) VALUES (%s, %s)",
                       (a.regla_id, a.descripcion))

        # Tabla padre
        cursor.execute("INSERT INTO alertas (fecha, nivel, categoria, resumen, id_agente, id_regla, log_original) "
                       "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                       (a.fecha, a.nivel, a.categoria(), a.resumen(),
                        a.agente.id, a.regla_id, a.log_original or None))
        id_alerta = cursor.lastrowid

        # Tabla hija, dependiendo del tipo de alerta
        if isinstance(a, AlertaIntegridad):
            cursor.execute("INSERT INTO alerta_integridad (id_alerta, ruta_archivo, evento) "
                           "VALUES (%s, %s, %s)", (id_alerta, a.ruta_archivo, a.evento))
        elif isinstance(a, AlertaAutenticacion):
            cursor.execute("INSERT INTO alerta_autenticacion (id_alerta, usuario, ip_origen, exitoso) "
                           "VALUES (%s, %s, %s, %s)", (id_alerta, a.usuario, a.ip_origen, a.exitoso))
        elif isinstance(a, AlertaPaquete):
            cursor.execute("INSERT INTO alerta_paquete (id_alerta, paquete) VALUES (%s, %s)",
                           (id_alerta, a.paquete))
        return True
