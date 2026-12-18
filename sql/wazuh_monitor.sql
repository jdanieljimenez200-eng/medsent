DROP DATABASE IF EXISTS wazuh_monitor;
CREATE DATABASE wazuh_monitor CHARACTER SET utf8mb4;
USE wazuh_monitor;


-- ---------- TABLAS ----------

CREATE TABLE agentes (
    id_agente VARCHAR(10) PRIMARY KEY,
    nombre    VARCHAR(50) NOT NULL,
    ip        VARCHAR(45)
);

-- Las reglas de Wazuh que disparan las alertas
CREATE TABLE reglas (
    id_regla    VARCHAR(10) PRIMARY KEY,
    descripcion VARCHAR(255) NOT NULL
);

-- Tabla "padre" con lo que tienen todas las alertas (clase Alerta)
CREATE TABLE alertas (
    id_alerta    INT AUTO_INCREMENT PRIMARY KEY,
    fecha        DATETIME NOT NULL,
    nivel        INT NOT NULL,
    categoria    VARCHAR(20) NOT NULL,   -- Integridad, Autenticación, Software o General
    resumen      TEXT,                   -- el texto de resumen() en Python
    id_agente    VARCHAR(10) NOT NULL,
    id_regla     VARCHAR(10) NOT NULL,
    log_original TEXT
);

-- Tablas "hijas", una por cada clase que hereda de Alerta.
-- Usan el mismo id_alerta que la tabla padre (relacion 1 a 1)

-- AlertaIntegridad
CREATE TABLE alerta_integridad (
    id_alerta    INT PRIMARY KEY,
    ruta_archivo VARCHAR(255) NOT NULL,
    evento       VARCHAR(20) NOT NULL    -- added / modified / deleted
);

-- AlertaAutenticacion
CREATE TABLE alerta_autenticacion (
    id_alerta INT PRIMARY KEY,
    usuario   VARCHAR(50),
    ip_origen VARCHAR(45),
    exitoso   BOOLEAN NOT NULL
);

-- AlertaPaquete
CREATE TABLE alerta_paquete (
    id_alerta INT PRIMARY KEY,
    paquete   VARCHAR(100) NOT NULL
);

-- Aqui el trigger va guardando las IPs que parecen estar haciendo fuerza bruta
CREATE TABLE ips_sospechosas (
    ip              VARCHAR(45) PRIMARY KEY,
    intentos        INT,
    fecha_deteccion DATETIME
);


-- ---------- ALTERS ----------

-- Cada alerta pertenece a un agente y a una regla
ALTER TABLE alertas
    ADD CONSTRAINT fk_alertas_agente
    FOREIGN KEY (id_agente) REFERENCES agentes(id_agente);

ALTER TABLE alertas
    ADD CONSTRAINT fk_alertas_regla
    FOREIGN KEY (id_regla) REFERENCES reglas(id_regla);

-- Las tablas hijas apuntan a la alerta padre.
-- ON DELETE CASCADE: si se borra la alerta, se borra tambien su detalle
ALTER TABLE alerta_integridad
    ADD CONSTRAINT fk_integridad_alerta
    FOREIGN KEY (id_alerta) REFERENCES alertas(id_alerta) ON DELETE CASCADE;

ALTER TABLE alerta_autenticacion
    ADD CONSTRAINT fk_autenticacion_alerta
    FOREIGN KEY (id_alerta) REFERENCES alertas(id_alerta) ON DELETE CASCADE;

ALTER TABLE alerta_paquete
    ADD CONSTRAINT fk_paquete_alerta
    FOREIGN KEY (id_alerta) REFERENCES alertas(id_alerta) ON DELETE CASCADE;

-- Igual que el setter de Alerta.nivel en Python: Wazuh solo usa niveles del 0 al 15
ALTER TABLE alertas
    ADD CONSTRAINT chk_nivel CHECK (nivel BETWEEN 0 AND 15);

-- El evento de integridad solo puede ser uno de estos tres
ALTER TABLE alerta_integridad
    ADD CONSTRAINT chk_evento CHECK (evento IN ('added', 'modified', 'deleted'));

-- Indices para que las busquedas por fecha y por IP sean mas rapidas
ALTER TABLE alertas ADD INDEX idx_alertas_fecha (fecha);
ALTER TABLE alerta_autenticacion ADD INDEX idx_autenticacion_ip (ip_origen);


-- ---------- FUNCION, PROCEDIMIENTO Y TRIGGER ----------
-- DELIMITER cambia el ";" por "//" mientras se escribe el codigo,
-- porque dentro del BEGIN ... END tambien usamos ";"

DELIMITER //

-- Hace lo mismo que la propiedad "severidad" de la clase Alerta en Python
CREATE FUNCTION fn_severidad(p_nivel INT)
RETURNS VARCHAR(10)
DETERMINISTIC
BEGIN
    IF p_nivel >= 12 THEN
        RETURN 'CRÍTICA';
    ELSEIF p_nivel >= 7 THEN
        RETURN 'ALTA';
    ELSEIF p_nivel >= 4 THEN
        RETURN 'MEDIA';
    ELSE
        RETURN 'BAJA';
    END IF;
END //

-- Ver las alertas de un agente. Uso: CALL sp_alertas_por_agente('001');
CREATE PROCEDURE sp_alertas_por_agente(IN p_id_agente VARCHAR(10))
BEGIN
    SELECT a.fecha, a.nivel, fn_severidad(a.nivel) AS severidad,
           a.categoria, r.descripcion
    FROM alertas a
    JOIN reglas r ON a.id_regla = r.id_regla
    WHERE a.id_agente = p_id_agente
    ORDER BY a.fecha DESC;
END //

-- Cada vez que entra un login FALLIDO, cuenta cuantos fallos lleva esa IP.
-- Si ya son 3 o mas, la guarda (o la actualiza) en ips_sospechosas.
CREATE TRIGGER trg_fuerza_bruta
AFTER INSERT ON alerta_autenticacion
FOR EACH ROW
BEGIN
    DECLARE fallidos INT;

    IF NEW.exitoso = FALSE THEN

        SELECT COUNT(*) INTO fallidos
        FROM alerta_autenticacion
        WHERE ip_origen = NEW.ip_origen AND exitoso = FALSE;

        IF fallidos >= 3 THEN
            IF EXISTS (SELECT * FROM ips_sospechosas WHERE ip = NEW.ip_origen) THEN
                UPDATE ips_sospechosas
                SET intentos = fallidos
                WHERE ip = NEW.ip_origen;
            ELSE
                INSERT INTO ips_sospechosas (ip, intentos, fecha_deteccion)
                VALUES (NEW.ip_origen, fallidos, NOW());
            END IF;
        END IF;

    END IF;
END //

DELIMITER ;


-- ---------- VISTAS ----------

-- Todas las alertas con el nombre del agente, la descripcion y la severidad
CREATE VIEW v_alertas_detalle AS
SELECT a.id_alerta,
       a.fecha,
       a.nivel,
       fn_severidad(a.nivel) AS severidad,
       a.categoria,
       ag.nombre AS agente,
       ag.ip AS ip_agente,
       r.descripcion,
       a.resumen
FROM alertas a
JOIN agentes ag ON a.id_agente = ag.id_agente
JOIN reglas r ON a.id_regla = r.id_regla;

-- Solo las alertas ALTAS y CRITICAS (nivel 7 o mas), las mas nuevas primero
CREATE VIEW v_alertas_altas AS
SELECT *
FROM v_alertas_detalle
WHERE nivel >= 7
ORDER BY fecha DESC;

-- Cuantas alertas hay de cada severidad
CREATE VIEW v_resumen_severidad AS
SELECT fn_severidad(nivel) AS severidad,
       COUNT(*) AS total
FROM alertas
GROUP BY severidad;

-- Cuantas alertas hay de cada categoria
CREATE VIEW v_resumen_categoria AS
SELECT categoria,
       COUNT(*) AS total
FROM alertas
GROUP BY categoria
ORDER BY total DESC;

-- Resumen por agente: cuantas alertas tiene, la mas grave y la ultima
-- (LEFT JOIN para que salgan tambien los agentes sin alertas)
CREATE VIEW v_alertas_por_agente AS
SELECT ag.id_agente,
       ag.nombre,
       COUNT(a.id_alerta) AS total_alertas,
       MAX(a.nivel) AS nivel_maximo,
       MAX(a.fecha) AS ultima_alerta
FROM agentes ag
LEFT JOIN alertas a ON ag.id_agente = a.id_agente
GROUP BY ag.id_agente, ag.nombre;

-- IPs con 3 o mas logins fallidos (lo mismo que posibles_fuerza_bruta() en Python)
CREATE VIEW v_fuerza_bruta AS
SELECT aa.ip_origen,
       COUNT(*) AS intentos_fallidos,
       MIN(a.fecha) AS primer_intento,
       MAX(a.fecha) AS ultimo_intento
FROM alerta_autenticacion aa
JOIN alertas a ON aa.id_alerta = a.id_alerta
WHERE aa.exitoso = FALSE
GROUP BY aa.ip_origen
HAVING COUNT(*) >= 3;

-- Archivos que se crearon, modificaron o borraron
CREATE VIEW v_archivos_modificados AS
SELECT a.fecha,
       ag.nombre AS agente,
       ai.ruta_archivo,
       ai.evento,
       fn_severidad(a.nivel) AS severidad
FROM alerta_integridad ai
JOIN alertas a ON ai.id_alerta = a.id_alerta
JOIN agentes ag ON a.id_agente = ag.id_agente
ORDER BY a.fecha DESC;
