from database import get_db

RBAC_OPERATIONS = [
    ("consultar_usuarios", "Consultar usuarios"),
    ("crear_usuarios", "Crear usuarios"),
    ("modificar_usuarios", "Modificar usuarios"),
    ("eliminar_usuarios", "Eliminar usuarios"),
    ("consultar_recursos", "Consultar recursos"),
    ("modificar_recursos", "Modificar recursos"),
    ("autorizar_solicitudes", "Autorizar solicitudes"),
    ("consultar_auditoria", "Consultar auditoría"),
    ("modificar_politicas", "Modificar políticas"),
    ("administrar_dispositivos", "Administrar dispositivos")
]

RBAC_MATRIX = {
    "Administrador": {k: True for k, _ in RBAC_OPERATIONS},
    "Profesor": {
        "consultar_usuarios": True, "crear_usuarios": False, "modificar_usuarios": False,
        "eliminar_usuarios": False, "consultar_recursos": True, "modificar_recursos": True,
        "autorizar_solicitudes": True, "consultar_auditoria": False, "modificar_politicas": False,
        "administrar_dispositivos": False
    },
    "Técnico": {
        "consultar_usuarios": False, "crear_usuarios": False, "modificar_usuarios": False,
        "eliminar_usuarios": False, "consultar_recursos": True, "modificar_recursos": True,
        "autorizar_solicitudes": False, "consultar_auditoria": False, "modificar_politicas": False,
        "administrar_dispositivos": True
    },
    "Estudiante": {
        "consultar_usuarios": False, "crear_usuarios": False, "modificar_usuarios": False,
        "eliminar_usuarios": False, "consultar_recursos": True, "modificar_recursos": False,
        "autorizar_solicitudes": False, "consultar_auditoria": False, "modificar_politicas": False,
        "administrar_dispositivos": False
    },
    "Auditor": {
        "consultar_usuarios": True, "crear_usuarios": False, "modificar_usuarios": False,
        "eliminar_usuarios": False, "consultar_recursos": True, "modificar_recursos": False,
        "autorizar_solicitudes": False, "consultar_auditoria": True, "modificar_politicas": False,
        "administrar_dispositivos": False
    }
}

VLANS = [
    {"id": "VLAN 10", "name": "Administración", "subnet": "10.10.10.0/24", "desc": "Consolas IAM, bastiones y gestión privilegiada."},
    {"id": "VLAN 20", "name": "Profesores", "subnet": "10.10.20.0/24", "desc": "Estaciones docentes y gestión académica."},
    {"id": "VLAN 30", "name": "Estudiantes", "subnet": "10.10.30.0/24", "desc": "Equipos de prácticas en laboratorio."},
    {"id": "VLAN 40", "name": "Dispositivos IoT", "subnet": "10.10.40.0/24", "desc": "Cerraduras, sensores y cámaras aisladas."},
    {"id": "VLAN 50", "name": "Servidores", "subnet": "10.10.50.0/24", "desc": "Servicios académicos y laboratorios virtualizados."}
]

ACL_RULES = [
    {"id": "ACL-01", "src": "VLAN 30", "dst": "VLAN 10", "proto": "ANY", "action": "DENY", "reason": "Estudiantes no pueden acceder al segmento de administración."},
    {"id": "ACL-02", "src": "VLAN 40", "dst": "VLAN 10", "proto": "ANY", "action": "DENY", "reason": "Dispositivos IoT no pueden iniciar conexiones hacia administración."},
    {"id": "ACL-03", "src": "VLAN 30", "dst": "VLAN 50", "proto": "HTTPS/443", "action": "ALLOW", "reason": "Estudiantes acceden a servicios académicos publicados por HTTPS."},
    {"id": "ACL-04", "src": "VLAN 20", "dst": "VLAN 50", "proto": "HTTPS/443", "action": "ALLOW", "reason": "Profesores acceden a recursos académicos autorizados."},
    {"id": "ACL-05", "src": "VLAN 10", "dst": "ANY", "proto": "ANY", "action": "ALLOW", "reason": "Administradores consultan y gestionan todos los segmentos."},
    {"id": "ACL-06", "src": "VLAN 40", "dst": "VLAN 50", "proto": "MQTT/8883", "action": "ALLOW", "reason": "Telemetría IoT cifrada hacia colector de servidores."}
]

def log_audit_event(identity, resource, operation, result, reason):
    conn = get_db()
    cur = conn.cursor()
    last_id = cur.execute("SELECT COALESCE(MAX(id), 0) FROM audit_logs").fetchone()[0]
    event_code = f"EVT-{1001 + last_id}"
    cur.execute(
        "INSERT INTO audit_logs (event_code, timestamp, identity, resource, operation, result, reason) VALUES (?, datetime('now', 'localtime'), ?, ?, ?, ?, ?)",
        (event_code, identity, resource, operation, result, reason)
    )
    conn.commit()
    conn.close()

def has_rbac_permission(user, operation):
    if not user:
        return False
    return bool(RBAC_MATRIX.get(user["role"], {}).get(operation, False))

def evaluate_acl(src_vlan, dst_vlan, proto="HTTPS/443"):
    if src_vlan == dst_vlan:
        return {"allowed": True, "rule_id": "INTRA-VLAN", "reason": "Tráfico dentro del mismo segmento lógico."}

    for rule in ACL_RULES:
        src_match = rule["src"] == src_vlan or rule["src"] == "ANY"
        dst_match = rule["dst"] == dst_vlan or rule["dst"] == "ANY"
        proto_match = rule["proto"] == proto or rule["proto"] == "ANY"
        if src_match and dst_match and proto_match:
            return {
                "allowed": rule["action"] == "ALLOW",
                "rule_id": rule["id"],
                "reason": rule["reason"]
            }

    return {
        "allowed": False,
        "rule_id": "ACL-IMPLICIT-DENY",
        "reason": "Denegación implícita: no existe regla ACL que autorice el flujo entre segmentos."
    }

def evaluate_access_request(user_id, resource_id, operation, hour=12, device_trust="Confiable"):
    conn = get_db()
    policies_rows = conn.execute("SELECT id, enabled FROM policies").fetchall()
    policies = {row["id"]: bool(row["enabled"]) for row in policies_rows}
    trace = []

    if not user_id:
        conn.close()
        return {
            "decision": "DENEGADO",
            "rule": "AUTH-00 · Sesión No Autenticada",
            "reason": "Usuario anónimo sin sesión activa en Microsoft Entra ID.",
            "trace": ["[FALLO] Identidad no autenticada. Denegación por defecto."]
        }

    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        conn.close()
        return {
            "decision": "DENEGADO",
            "rule": "ID-404 · Identidad Inexistente",
            "reason": "La identidad solicitante no existe en el directorio.",
            "trace": ["[FALLO] Identidad desconocida."]
        }
    trace.append(f"[OK] Identidad verificada: {user['name']} ({user['role']}).")

    if policies.get("ABAC-03", True) and not user["active"]:
        conn.close()
        return {
            "decision": "DENEGADO",
            "rule": "ABAC-03 · Cuenta Deshabilitada",
            "reason": "La cuenta del usuario se encuentra deshabilitada.",
            "trace": trace + ["[FALLO] ABAC-03: Cuenta inactiva."]
        }
    trace.append("[OK] Estado de cuenta activo.")

    resource = conn.execute("SELECT * FROM resources WHERE id = ?", (resource_id,)).fetchone()
    conn.close()
    if not resource:
        return {
            "decision": "DENEGADO",
            "rule": "RES-404 · Recurso Inexistente",
            "reason": "El recurso solicitado no existe o no está registrado.",
            "trace": trace + ["[FALLO] Recurso no encontrado en inventario."]
        }
    trace.append(f"[OK] Recurso localizado: {resource['name']} ({resource['vlan']}, {resource['classification']}).")

    acl_check = evaluate_acl(user["vlan"], resource["vlan"], "HTTPS/443")
    if not acl_check["allowed"]:
        return {
            "decision": "DENEGADO",
            "rule": f"{acl_check['rule_id']} · Segmentación de Red",
            "reason": f"Bloqueo de red ({user['vlan']} -> {resource['vlan']}): {acl_check['reason']}",
            "trace": trace + [f"[FALLO] {acl_check['rule_id']}: {acl_check['reason']}"]
        }
    trace.append(f"[OK] Red ACL ({user['vlan']} -> {resource['vlan']}) permitida por {acl_check['rule_id']}.")

    if not has_rbac_permission(user, operation):
        return {
            "decision": "DENEGADO",
            "rule": f"RBAC-{user['role'].upper()}",
            "reason": f"El rol '{user['role']}' no tiene permiso para ejecutar '{operation}'.",
            "trace": trace + [f"[FALLO] RBAC: Operación '{operation}' denegada para rol {user['role']}."]
        }
    trace.append(f"[OK] Matriz RBAC permite '{operation}' para el rol {user['role']}.")

    if policies.get("ABAC-04", True) and device_trust == "No confiable" and resource["classification"] in ("Restringido", "Crítico"):
        return {
            "decision": "DENEGADO",
            "rule": "ABAC-04 · Dispositivo No Confiable",
            "reason": f"Dispositivo no confiable bloqueado para recursos de nivel '{resource['classification']}'.",
            "trace": trace + ["[FALLO] ABAC-04: Postura de dispositivo insuficiente."]
        }
    trace.append(f"[OK] Postura de dispositivo ({device_trust}) válida.")

    if policies.get("ABAC-01", True) and user["role"] == "Estudiante" and user["dept"] != resource["dept"]:
        return {
            "decision": "DENEGADO",
            "rule": "ABAC-01 · Aislamiento Departamental",
            "reason": f"Estudiante del departamento '{user['dept']}' no puede acceder a recursos de '{resource['dept']}'.",
            "trace": trace + [f"[FALLO] ABAC-01: Departamento usuario ({user['dept']}) != recurso ({resource['dept']})."]
        }

    if policies.get("ABAC-02", True) and user["role"] == "Técnico" and (hour < 7 or hour > 20):
        return {
            "decision": "DENEGADO",
            "rule": "ABAC-02 · Fuera de Horario Autorizado",
            "reason": f"Hora solicitada ({hour}:00) fuera de la ventana operativa de técnicos (07:00–20:00).",
            "trace": trace + [f"[FALLO] ABAC-02: Hora {hour}:00 fuera de rango."]
        }
    trace.append(f"[OK] Condiciones contextuales ABAC cumplidas (Hora: {hour}:00).")

    if policies.get("ReBAC-01", True):
        if user["role"] == "Profesor" and resource["owner_id"] != user["id"]:
            return {
                "decision": "DENEGADO",
                "rule": "ReBAC-01 · Sin Titularidad Académica",
                "reason": "El profesor no es responsable directo de este recurso académico.",
                "trace": trace + ["[FALLO] ReBAC-01: El usuario no figura como owner_id del recurso."]
            }
        if user["role"] == "Técnico" and operation == "modificar_recursos" and resource["assigned_tech_id"] != user["id"]:
            return {
                "decision": "DENEGADO",
                "rule": "ReBAC-01 · Equipo No Asignado",
                "reason": "El técnico no tiene asignado el mantenimiento de este equipo.",
                "trace": trace + ["[FALLO] ReBAC-01: El usuario no figura como assigned_tech_id del recurso."]
            }
    trace.append("[OK] Validación relacional ReBAC satisfactoria.")

    return {
        "decision": "PERMITIDO",
        "rule": "POL-ALLOW · Cumplimiento Multicapa",
        "reason": "Solicitud autorizada tras superar validación de Identidad, ACL, RBAC, ABAC y ReBAC.",
        "trace": trace
    }
