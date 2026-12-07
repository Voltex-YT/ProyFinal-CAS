import sqlite3
import os
from werkzeug.security import generate_password_hash

DB_PATH = os.path.join(os.path.dirname(__file__), "cas_lab.db")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db(force_reset=False):
    if force_reset and os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = get_db()
    cur = conn.cursor()

    cur.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            dept TEXT NOT NULL,
            vlan TEXT NOT NULL,
            mfa_enabled INTEGER NOT NULL DEFAULT 1,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS resources (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            type TEXT NOT NULL,
            dept TEXT NOT NULL,
            vlan TEXT NOT NULL,
            classification TEXT NOT NULL,
            owner_id TEXT NOT NULL,
            assigned_tech_id TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS policies (
            id TEXT PRIMARY KEY,
            model TEXT NOT NULL,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS iot_devices (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            type TEXT NOT NULL,
            location TEXT NOT NULL,
            vlan TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            access_level TEXT NOT NULL,
            allowed_roles TEXT NOT NULL,
            last_state TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_code TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            identity TEXT NOT NULL,
            resource TEXT NOT NULL,
            operation TEXT NOT NULL,
            result TEXT NOT NULL,
            reason TEXT NOT NULL
        );
    ''')

    count = cur.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count == 0:
        default_hash = generate_password_hash("Buap2026!")
        users_seed = [
            ("USR-001", "Gustavo Flores (Admin Laboratorio)", default_hash, "Administrador", "TI", "VLAN 10", 1, 1, "2026-01-10"),
            ("USR-002", "Dr. Enrique Morales (Docente)", default_hash, "Profesor", "Seguridad", "VLAN 20", 1, 1, "2026-11-02"),
            ("USR-003", "Mtra. Elena Ríos (Docente Redes)", default_hash, "Profesor", "Redes", "VLAN 20", 1, 1, "2026-11-02"),
            ("USR-004", "Ing. Carlos Méndez (Soporte Lab)", default_hash, "Técnico", "IoT", "VLAN 10", 1, 1, "2026-11-03"),
            ("USR-005", "Jesús Neria (Alumno Seguridad)", default_hash, "Estudiante", "Seguridad", "VLAN 30", 0, 1, "2026-11-04"),
            ("USR-006", "Lic. Sofía Torres (Auditoría Interna)", default_hash, "Auditor", "Seguridad", "VLAN 10", 1, 1, "2026-11-04"),
            ("USR-007", "Cuenta Suspendida Prueba", default_hash, "Estudiante", "Seguridad", "VLAN 30", 0, 0, "2026-11-05")
        ]
        cur.executemany("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", users_seed)

        resources_seed = [
            ("RES-01", "Servidor Prácticas Ciberseguridad", "Servidor", "Seguridad", "VLAN 50", "Interno", "USR-002", "USR-004"),
            ("RES-02", "Laboratorio Virtual de Redes", "Laboratorio", "Redes", "VLAN 50", "Interno", "USR-003", "USR-001"),
            ("RES-03", "Consola de Administración IAM", "Aplicación", "Sistemas", "VLAN 10", "Crítico", "USR-001", "USR-001"),
            ("RES-04", "Gateway Telemetría IoT", "Red", "IoT", "VLAN 40", "Restringido", "USR-002", "USR-004"),
            ("RES-05", "Servidor Core Directorio Entra", "Servidor", "Sistemas", "VLAN 10", "Crítico", "USR-001", "USR-001")
        ]
        cur.executemany("INSERT INTO resources VALUES (?, ?, ?, ?, ?, ?, ?, ?)", resources_seed)

        policies_seed = [
            ("ABAC-01", "ABAC", "Aislamiento Departamental de Estudiantes", "Un estudiante solo puede consultar recursos pertenecientes a su mismo departamento académico.", 1),
            ("ABAC-02", "ABAC", "Ventana Horaria de Mantenimiento Técnico", "Un técnico únicamente puede modificar recursos o dispositivos dentro del horario laboral (07:00 a 20:00 hrs).", 1),
            ("ABAC-03", "ABAC", "Bloqueo de Identidades Deshabilitadas", "Ninguna cuenta con estado inactivo/deshabilitado puede ejecutar operaciones.", 1),
            ("ABAC-04", "ABAC", "Postura de Confianza del Dispositivo", "Dispositivos marcados como 'No confiable' tienen denegado el acceso a recursos Restringidos o Críticos.", 1),
            ("ReBAC-01", "ReBAC", "Titularidad Académica y Asignación Técnica", "Profesores solo modifican recursos bajo su titularidad (owner_id); Técnicos solo modifican equipos asignados (assigned_tech_id).", 1)
        ]
        cur.executemany("INSERT INTO policies VALUES (?, ?, ?, ?, ?)", policies_seed)

        iot_seed = [
            ("IOT-01", "Cerradura Electrónica Lab CC03", "Actuador de Acceso", "Puerta Principal Lab 1", "VLAN 40", 1, "Restringido", "Administrador,Profesor,Técnico", "Cerrada"),
            ("IOT-02", "Sensor Biométrico / RFID Entrada", "Sensor de Acceso", "Acceso Norte", "VLAN 40", 1, "Interno", "Administrador,Profesor,Técnico,Estudiante", "En espera"),
            ("IOT-03", "Equipo de Monitoreo Ambiental", "Telemetría / Cámara", "Rack Servidores VLAN 50", "VLAN 40", 0, "Crítico", "Administrador,Técnico", "Deshabilitado")
        ]
        cur.executemany("INSERT INTO iot_devices VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", iot_seed)

        cur.execute(
            "INSERT INTO audit_logs (event_code, timestamp, identity, resource, operation, result, reason) VALUES (?, datetime('now', 'localtime'), ?, ?, ?, ?, ?)",
            ("EVT-1001", "USR-001 (Admin Laboratorio)", "Sistema IAM", "Inicialización", "PERMITIDO", "Arranque de servidor Flask y carga de políticas por defecto.")
        )

    conn.commit()
    conn.close()
