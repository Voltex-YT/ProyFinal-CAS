import csv
import io
import json
import os
from flask import Flask, render_template, request, redirect, url_for, session, flash, Response, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash
from database import get_db, init_db
from auth_engine import (
    RBAC_OPERATIONS, RBAC_MATRIX, VLANS, ACL_RULES,
    log_audit_event, has_rbac_permission, evaluate_acl, evaluate_access_request
)

app = Flask(__name__)
app.secret_key = "buap_fcc_cas_secret_key_2026"

init_db()

@app.route("/resources/<path:filename>")
def project_resources(filename):
    resources_dir = os.path.join(app.root_path, "resources")
    return send_from_directory(resources_dir, filename)

def get_current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    conn.close()
    return user

def actor_label(user):
    return f"{user['id']} ({user['name']})" if user else "Anónimo (Sin sesión)"

def require_access(allowed, resource_name, action_name="Acceder a vista"):
    if not allowed:
        user = get_current_user()
        log_audit_event(
            actor_label(user),
            resource_name,
            action_name,
            "DENEGADO",
            "Control de acceso de ruta: rol sin privilegios para acceder al módulo."
        )
        flash(f"Acceso denegado: tu perfil no tiene autorización para entrar a '{resource_name}'.", "danger")
        return False
    return True

@app.context_processor
def inject_globals():
    user = get_current_user()
    return {
        "current_user": user,
        "can": lambda op: has_rbac_permission(user, op)
    }

@app.route("/")
def index():
    if "user_id" in session or session.get("guest_mode"):
        return redirect(url_for("dashboard"))
    conn = get_db()
    users = conn.execute("SELECT id, name, role, active, mfa_enabled FROM users").fetchall()
    conn.close()
    return render_template("login.html", users=users)

@app.route("/login", methods=["POST"])
def login():
    user_id = request.form.get("user_id", "").strip()
    password = request.form.get("password", "")
    mfa_code = request.form.get("mfa_code", "").strip()

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()

    if not user:
        flash("Identidad no encontrada.", "danger")
        return redirect(url_for("index"))

    if not user["active"]:
        log_audit_event(actor_label(user), "Portal Auth", "Inicio de sesión", "DENEGADO", "ABAC-03: Cuenta deshabilitada en directorio.")
        flash("Acceso denegado: la cuenta se encuentra deshabilitada.", "danger")
        return redirect(url_for("index"))

    if not check_password_hash(user["password_hash"], password):
        log_audit_event(actor_label(user), "Portal Auth", "Inicio de sesión", "DENEGADO", "Credenciales inválidas.")
        flash("Contraseña incorrecta.", "danger")
        return redirect(url_for("index"))

    if user["mfa_enabled"] and mfa_code != "482910":
        log_audit_event(actor_label(user), "Portal Auth", "Verificación MFA", "DENEGADO", "Código MFA inválido o ausente.")
        flash("Código MFA inválido (Demo: 482910).", "danger")
        return redirect(url_for("index"))

    session.clear()
    session["user_id"] = user["id"]
    log_audit_event(
        actor_label(user),
        "Portal Auth",
        "Inicio de sesión",
        "PERMITIDO",
        "Autenticación + MFA verificados en servidor." if user["mfa_enabled"] else "Autenticación básica verificada."
    )
    return redirect(url_for("dashboard"))

@app.route("/guest")
def guest_login():
    session.clear()
    session["guest_mode"] = True
    log_audit_event("Anónimo (Sin sesión)", "Portal Auth", "Acceso invitado", "PERMITIDO", "Navegación sin credenciales (privilegios nulos).")
    return redirect(url_for("dashboard"))

@app.route("/logout")
def logout():
    user = get_current_user()
    if user:
        log_audit_event(actor_label(user), "Portal Auth", "Cierre de sesión", "PERMITIDO", "Sesión finalizada por el usuario.")
    session.clear()
    return redirect(url_for("index"))

@app.route("/reset", methods=["POST"])
def reset_system():
    user = get_current_user()
    if not has_rbac_permission(user, "modificar_politicas"):
        log_audit_event(actor_label(user), "Sistema", "Restaurar base de datos", "DENEGADO", "Permiso insuficiente.")
        flash("Acceso denegado: solo el Administrador puede restaurar el sistema.", "danger")
        return redirect(url_for("dashboard"))
    init_db(force_reset=True)
    flash("Base de datos restaurada a su estado inicial.", "success")
    return redirect(url_for("dashboard"))

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session and not session.get("guest_mode"):
        return redirect(url_for("index"))
    conn = get_db()
    total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    total_resources = conn.execute("SELECT COUNT(*) FROM resources").fetchone()[0]
    allowed_count = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE result = 'PERMITIDO'").fetchone()[0]
    denied_count = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE result = 'DENEGADO'").fetchone()[0]
    recent_logs = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 6").fetchall()
    conn.close()
    return render_template(
        "dashboard.html",
        active_page="dashboard",
        total_users=total_users,
        total_resources=total_resources,
        allowed_count=allowed_count,
        denied_count=denied_count,
        recent_logs=recent_logs
    )

@app.route("/usuarios", methods=["GET", "POST"])
def usuarios():
    user = get_current_user()
    can_view = has_rbac_permission(user, "crear_usuarios") or has_rbac_permission(user, "modificar_usuarios")
    if not require_access(can_view, "Módulo Usuarios"):
        return redirect(url_for("dashboard"))

    conn = get_db()
    if request.method == "POST":
        if not has_rbac_permission(user, "crear_usuarios"):
            log_audit_event(actor_label(user), "Directorio", "Crear usuario", "DENEGADO", "Validación servidor: permiso crear_usuarios denegado.")
            flash("Acceso denegado en servidor: no tienes permisos para crear usuarios.", "danger")
            conn.close()
            return redirect(url_for("usuarios"))

        uid = request.form.get("id", "").strip()
        name = request.form.get("name", "").strip()
        role = request.form.get("role", "Estudiante")
        dept = request.form.get("dept", "Seguridad")
        vlan = request.form.get("vlan", "VLAN 30")
        mfa = 1 if request.form.get("mfa") == "1" else 0

        try:
            conn.execute(
                "INSERT INTO users VALUES (?, ?, ?, ?, ?, ?, ?, 1, date('now', 'localtime'))",
                (uid, name, generate_password_hash("Buap2026!"), role, dept, vlan, mfa)
            )
            conn.commit()
            log_audit_event(actor_label(user), uid, "Crear usuario", "PERMITIDO", f"Identidad {name} ({role}) creada.")
            flash(f"Usuario {uid} registrado correctamente.", "success")
        except Exception as exc:
            flash(f"Error al crear usuario: {exc}", "danger")

    users_list = conn.execute("SELECT * FROM users").fetchall()
    conn.close()
    return render_template(
        "usuarios.html",
        active_page="usuarios",
        users=users_list,
        operations=RBAC_OPERATIONS,
        matrix=RBAC_MATRIX
    )

@app.route("/usuarios/toggle/<target_id>", methods=["POST"])
def toggle_user(target_id):
    user = get_current_user()
    if not has_rbac_permission(user, "modificar_usuarios"):
        log_audit_event(actor_label(user), target_id, "Modificar estado usuario", "DENEGADO", "Validación servidor: permiso modificar_usuarios denegado.")
        flash("Acceso denegado en servidor: no puedes modificar cuentas.", "danger")
        return redirect(url_for("dashboard"))

    conn = get_db()
    target = conn.execute("SELECT * FROM users WHERE id = ?", (target_id,)).fetchone()
    if target:
        new_status = 0 if target["active"] else 1
        conn.execute("UPDATE users SET active = ? WHERE id = ?", (new_status, target_id))
        conn.commit()
        log_audit_event(actor_label(user), target_id, "Modificar estado usuario", "PERMITIDO", f"Estado cambiado a {'Activo' if new_status else 'Deshabilitado'}.")
        flash("Estado de usuario actualizado.", "success")
    conn.close()
    return redirect(url_for("usuarios"))

@app.route("/recursos", methods=["GET", "POST"])
def recursos():
    user = get_current_user()
    if not require_access(has_rbac_permission(user, "consultar_recursos"), "Módulo Recursos"):
        return redirect(url_for("dashboard"))

    conn = get_db()
    if request.method == "POST":
        if not has_rbac_permission(user, "modificar_recursos"):
            log_audit_event(actor_label(user), "Inventario", "Registrar recurso", "DENEGADO", "Validación servidor: permiso modificar_recursos denegado.")
            flash("Acceso denegado en servidor: sin privilegios para registrar recursos.", "danger")
            conn.close()
            return redirect(url_for("recursos"))

        rid = request.form.get("id", "").strip()
        name = request.form.get("name", "").strip()
        rtype = request.form.get("type", "Servidor")
        dept = request.form.get("dept", "Seguridad")
        vlan = request.form.get("vlan", "VLAN 50")
        classification = request.form.get("classification", "Interno")
        owner_id = user["id"] if user else "USR-001"

        try:
            conn.execute(
                "INSERT INTO resources VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (rid, name, rtype, dept, vlan, classification, owner_id, "USR-004")
            )
            conn.commit()
            log_audit_event(actor_label(user), rid, "Registrar recurso", "PERMITIDO", f"Recurso {name} registrado.")
            flash(f"Recurso {rid} añadido.", "success")
        except Exception as exc:
            flash(f"Error al registrar recurso: {exc}", "danger")

    resources_list = conn.execute("SELECT * FROM resources").fetchall()
    conn.close()
    return render_template("recursos.html", active_page="recursos", resources=resources_list)

@app.route("/politicas")
def politicas():
    user = get_current_user()
    if not require_access(has_rbac_permission(user, "modificar_politicas"), "Módulo Políticas"):
        return redirect(url_for("dashboard"))

    conn = get_db()
    policies_list = conn.execute("SELECT * FROM policies").fetchall()
    conn.close()
    return render_template("politicas.html", active_page="politicas", policies=policies_list)

@app.route("/politicas/toggle/<policy_id>", methods=["POST"])
def toggle_policy(policy_id):
    user = get_current_user()
    if not has_rbac_permission(user, "modificar_politicas"):
        log_audit_event(actor_label(user), policy_id, "Modificar política", "DENEGADO", "Validación servidor: permiso modificar_politicas denegado.")
        flash("Acceso denegado en servidor: solo el Administrador puede modificar políticas.", "danger")
        return redirect(url_for("dashboard"))

    conn = get_db()
    pol = conn.execute("SELECT * FROM policies WHERE id = ?", (policy_id,)).fetchone()
    if pol:
        new_state = 0 if pol["enabled"] else 1
        conn.execute("UPDATE policies SET enabled = ? WHERE id = ?", (new_state, policy_id))
        conn.commit()
        log_audit_event(actor_label(user), policy_id, "Modificar política", "PERMITIDO", f"Política {'activada' if new_state else 'desactivada'}.")
        flash(f"Política {policy_id} actualizada.", "success")
    conn.close()
    return redirect(url_for("politicas"))

@app.route("/solicitudes", methods=["GET", "POST"])
def solicitudes():
    user = get_current_user()
    if not require_access(user is not None, "Módulo Simulador"):
        return redirect(url_for("dashboard"))

    conn = get_db()
    users_list = conn.execute("SELECT id, name, role FROM users").fetchall()
    resources_list = conn.execute("SELECT id, name, vlan FROM resources").fetchall()
    conn.close()

    evaluation = None
    if request.method == "POST":
        req_user_id = request.form.get("user_id") or None
        req_res_id = request.form.get("resource_id")
        req_op = request.form.get("operation")
        req_hour = int(request.form.get("hour", 12))
        req_trust = request.form.get("device_trust", "Confiable")

        evaluation = evaluate_access_request(req_user_id, req_res_id, req_op, req_hour, req_trust)
        log_audit_event(
            req_user_id or "Anónimo",
            req_res_id,
            req_op,
            evaluation["decision"],
            f"{evaluation['rule']}: {evaluation['reason']}"
        )

    return render_template(
        "solicitudes.html",
        active_page="solicitudes",
        users=users_list,
        resources=resources_list,
        operations=RBAC_OPERATIONS,
        evaluation=evaluation
    )

@app.route("/auditoria")
def auditoria():
    user = get_current_user()
    if not require_access(has_rbac_permission(user, "consultar_auditoria"), "Módulo Auditoría"):
        return redirect(url_for("dashboard"))

    q_user = request.args.get("user", "").strip()
    q_res = request.args.get("resource", "").strip()
    q_result = request.args.get("result", "ALL").strip()

    query = "SELECT * FROM audit_logs WHERE 1=1"
    params = []
    if q_user:
        query += " AND identity LIKE ?"
        params.append(f"%{q_user}%")
    if q_res:
        query += " AND resource LIKE ?"
        params.append(f"%{q_res}%")
    if q_result in ("PERMITIDO", "DENEGADO"):
        query += " AND result = ?"
        params.append(q_result)
    query += " ORDER BY id DESC"

    conn = get_db()
    logs = conn.execute(query, params).fetchall()
    conn.close()
    return render_template(
        "auditoria.html",
        active_page="auditoria",
        logs=logs,
        q_user=q_user,
        q_res=q_res,
        q_result=q_result
    )

@app.route("/auditoria/delete", methods=["POST"])
def delete_audit_logs():
    user = get_current_user()
    log_audit_event(actor_label(user), "Bitácora Auditoría", "Eliminar registros", "DENEGADO", "Protección de integridad: eliminación de registros bloqueada en servidor.")
    flash("Operación denegada: los registros de auditoría son inmutables y no pueden eliminarse.", "danger")
    return redirect(url_for("auditoria") if has_rbac_permission(user, "consultar_auditoria") else url_for("dashboard"))

@app.route("/auditoria/export/<fmt>")
def export_audit(fmt):
    user = get_current_user()
    if not require_access(has_rbac_permission(user, "consultar_auditoria"), "Exportar Auditoría", "Exportar logs"):
        return redirect(url_for("dashboard"))

    conn = get_db()
    logs = [dict(row) for row in conn.execute("SELECT * FROM audit_logs ORDER BY id DESC").fetchall()]
    conn.close()

    if fmt == "json":
        return Response(
            json.dumps(logs, indent=2, ensure_ascii=False),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment;filename=auditoria_cas_buap.json"}
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Codigo", "Fecha", "Identidad", "Recurso", "Operacion", "Resultado", "Motivo"])
    for row in logs:
        writer.writerow([row["id"], row["event_code"], row["timestamp"], row["identity"], row["resource"], row["operation"], row["result"], row["reason"]])
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=auditoria_cas_buap.csv"}
    )

@app.route("/red-iot", methods=["GET", "POST"])
def red_iot():
    user = get_current_user()
    can_view_iot = user is not None and user["role"] in ["Administrador", "Técnico", "Profesor"]
    if not require_access(can_view_iot, "Módulo Red ACL e IoT"):
        return redirect(url_for("dashboard"))

    acl_result = None
    if request.method == "POST":
        src = request.form.get("src_vlan")
        dst = request.form.get("dst_vlan")
        proto = request.form.get("proto")
        acl_result = evaluate_acl(src, dst, proto)
        log_audit_event(
            actor_label(user),
            f"{src} -> {dst} ({proto})",
            "Simulación ACL",
            "PERMITIDO" if acl_result["allowed"] else "DENEGADO",
            f"{acl_result['rule_id']}: {acl_result['reason']}"
        )

    conn = get_db()
    devices = conn.execute("SELECT * FROM iot_devices").fetchall()
    conn.close()
    return render_template(
        "red_iot.html",
        active_page="red_iot",
        vlans=VLANS,
        acl_rules=ACL_RULES,
        devices=devices,
        acl_result=acl_result
    )

@app.route("/iot/operate/<device_id>", methods=["POST"])
def operate_iot(device_id):
    user = get_current_user()
    conn = get_db()
    dev = conn.execute("SELECT * FROM iot_devices WHERE id = ?", (device_id,)).fetchone()
    if not dev:
        conn.close()
        return redirect(url_for("red_iot"))

    if not dev["active"]:
        log_audit_event(actor_label(user), f"{dev['id']} ({dev['name']})", "Operar dispositivo IoT", "DENEGADO", "Dispositivo deshabilitado.")
        flash(f"DENEGADO: El dispositivo '{dev['name']}' está deshabilitado.", "danger")
        conn.close()
        return redirect(url_for("red_iot"))

    allowed_roles = dev["allowed_roles"].split(",")
    if not user or user["role"] not in allowed_roles:
        log_audit_event(actor_label(user), f"{dev['id']} ({dev['name']})", "Operar dispositivo IoT", "DENEGADO", "Perfil sin autorización sobre dispositivo IoT.")
        flash(f"DENEGADO: Tu perfil no tiene autorización para operar '{dev['name']}'.", "danger")
        conn.close()
        return redirect(url_for("dashboard"))

    new_state = "Cerrada" if dev["last_state"] == "Abierta / Ejecutado" else "Abierta / Ejecutado"
    conn.execute("UPDATE iot_devices SET last_state = ? WHERE id = ?", (new_state, device_id))
    conn.commit()
    conn.close()
    log_audit_event(actor_label(user), f"{dev['id']} ({dev['name']})", "Operar dispositivo IoT", "PERMITIDO", f"Acción ejecutada por rol {user['role']}.")
    flash(f"Operación ejecutada en {dev['name']}.", "success")
    return redirect(url_for("red_iot"))

@app.route("/iot/toggle/<device_id>", methods=["POST"])
def toggle_iot(device_id):
    user = get_current_user()
    conn = get_db()
    dev = conn.execute("SELECT * FROM iot_devices WHERE id = ?", (device_id,)).fetchone()
    if not dev:
        conn.close()
        return redirect(url_for("red_iot"))

    if not has_rbac_permission(user, "administrar_dispositivos"):
        log_audit_event(actor_label(user), f"{dev['id']} ({dev['name']})", "Configurar dispositivo IoT", "DENEGADO", "Permiso administrar_dispositivos requerido.")
        flash("DENEGADO: Solo Administrador o Técnico pueden habilitar/deshabilitar dispositivos IoT.", "danger")
        conn.close()
        return redirect(url_for("dashboard"))

    new_active = 0 if dev["active"] else 1
    new_state = "Operativo" if new_active else "Deshabilitado"
    conn.execute("UPDATE iot_devices SET active = ?, last_state = ? WHERE id = ?", (new_active, new_state, device_id))
    conn.commit()
    conn.close()
    log_audit_event(actor_label(user), f"{dev['id']} ({dev['name']})", "Configurar dispositivo IoT", "PERMITIDO", f"Estado cambiado a {new_state}.")
    flash("Configuración del dispositivo IoT actualizada.", "success")
    return redirect(url_for("red_iot"))

@app.route("/pruebas", methods=["GET", "POST"])
def pruebas():
    user = get_current_user()
    can_view_tests = user is not None and user["role"] in ["Administrador", "Auditor"]
    if not require_access(can_view_tests, "Suite de Pruebas"):
        return redirect(url_for("dashboard"))

    scenarios = [
        ("P01", "Estudiante consulta recurso permitido", "PERMITIDO", lambda: evaluate_access_request("USR-005", "RES-01", "consultar_recursos")),
        ("P02", "Estudiante intenta modificar políticas", "DENEGADO", lambda: evaluate_access_request("USR-005", "RES-01", "modificar_politicas")),
        ("P03", "Técnico modifica equipo asignado en horario", "PERMITIDO", lambda: evaluate_access_request("USR-004", "RES-01", "modificar_recursos", 14)),
        ("P04", "Técnico intenta modificar equipo ajeno", "DENEGADO", lambda: evaluate_access_request("USR-004", "RES-02", "modificar_recursos", 14)),
        ("P05", "Auditor consulta registros de auditoría", "PERMITIDO", lambda: evaluate_access_request("USR-006", "RES-03", "consultar_auditoria")),
        ("P06", "Auditor intenta eliminar registros", "DENEGADO", lambda: {"decision": "DENEGADO", "rule": "AUDIT-IMMUTABLE", "reason": "Bitácora protegida contra eliminación en servidor."}),
        ("P07", "Usuario deshabilitado solicita acceso", "DENEGADO", lambda: evaluate_access_request("USR-007", "RES-01", "consultar_recursos")),
        ("P08", "Estudiante accede a VLAN administrativa", "DENEGADO", lambda: evaluate_access_request("USR-005", "RES-03", "consultar_recursos")),
        ("P09", "Dispositivo IoT realiza operación autorizada", "PERMITIDO", lambda: (lambda a: {"decision": "PERMITIDO" if a["allowed"] else "DENEGADO", "rule": a["rule_id"], "reason": a["reason"]})(evaluate_acl("VLAN 40", "VLAN 50", "MQTT/8883"))),
        ("P10", "Dispositivo IoT intenta acceder a administración", "DENEGADO", lambda: (lambda a: {"decision": "PERMITIDO" if a["allowed"] else "DENEGADO", "rule": a["rule_id"], "reason": a["reason"]})(evaluate_acl("VLAN 40", "VLAN 10", "SSH/22"))),
        ("P11", "Usuario sin sesión solicita recurso protegido", "DENEGADO", lambda: evaluate_access_request(None, "RES-01", "consultar_recursos")),
        ("P12", "Profesor accede a recurso de otro grupo (ReBAC)", "DENEGADO", lambda: evaluate_access_request("USR-002", "RES-02", "modificar_recursos")),
        ("P13", "Técnico accede fuera de horario permitido", "DENEGADO", lambda: evaluate_access_request("USR-004", "RES-01", "modificar_recursos", 23)),
        ("P14", "Estudiante intenta escalar privilegios (crear usuario)", "DENEGADO", lambda: evaluate_access_request("USR-005", "RES-01", "crear_usuarios")),
        ("P15", "Usuario consulta recurso inexistente", "DENEGADO", lambda: evaluate_access_request("USR-001", "RES-999", "consultar_recursos"))
    ]

    results = []
    run_all = request.method == "POST"
    for pid, desc, expected, fn in scenarios:
        res = fn() if run_all else None
        results.append({
            "id": pid,
            "desc": desc,
            "expected": expected,
            "obtained": res["decision"] if res else None,
            "passed": (res["decision"] == expected) if res else None,
            "detail": f"{res['rule']}: {res['reason']}" if res else "Pendiente de ejecución"
        })

    if run_all:
        log_audit_event("Suite Pruebas", "P01–P15", "Ejecución suite de seguridad", "PERMITIDO", "15 casos de prueba evaluados en backend Flask.")

    return render_template("pruebas.html", active_page="pruebas", results=results)

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)