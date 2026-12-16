from datetime import datetime, timedelta, time as dt_time
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash
import os

app = Flask(
    __name__,
    template_folder="app/templates",
    static_folder="app/static"
)

app.secret_key = os.environ.get("SECRET_KEY", "clave-temporal-solo-local")

DIAS_SEMANA = [
    "lunes",
    "martes",
    "miercoles",
    "jueves",
    "viernes",
    "sabado",
    "domingo",
]


def obtener_conexion():
    return mysql.connector.connect(
        host=os.environ.get("DB_HOST", "localhost"),
        port=int(os.environ.get("DB_PORT", "3306")),
        user=os.environ.get("DB_USER", "root"),
        password=os.environ.get("DB_PASSWORD", ""),
        database=os.environ.get("DB_NAME", "beautytime"),
    )


def login_requerido(f):
    @wraps(f)
    def decorada(*args, **kwargs):
        if not session.get("id_usuario"):
            flash("Debes iniciar sesión para continuar.")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorada


def admin_requerido(f):
    @wraps(f)
    def decorada(*args, **kwargs):
        if not session.get("id_usuario"):
            flash("Debes iniciar sesión para acceder.")
            return redirect(url_for("login"))
        if session.get("rol") != "admin":
            flash("No tienes permisos de administrador.")
            return redirect(url_for("cliente_panel"))
        return f(*args, **kwargs)
    return decorada


def a_timedelta(valor):
    """Convierte datetime.time o datetime.timedelta (devuelto por MySQL TIME) a timedelta."""
    if isinstance(valor, timedelta):
        return valor
    if isinstance(valor, dt_time):
        return timedelta(hours=valor.hour, minutes=valor.minute, seconds=valor.second)
    raise ValueError("Formato de hora no válido.")


def formatear_hhmm(valor):
    """Devuelve 'HH:MM' para inputs de tipo time en HTML."""
    if isinstance(valor, timedelta):
        total_segundos = int(valor.total_seconds())
        horas = (total_segundos // 3600) % 24
        minutos = (total_segundos % 3600) // 60
        return f"{horas:02d}:{minutos:02d}"
    if isinstance(valor, dt_time):
        return f"{valor.hour:02d}:{valor.minute:02d}"
    texto = str(valor).strip()
    partes = texto.split(":")
    if len(partes) >= 2:
        return f"{int(partes[0]):02d}:{int(partes[1]):02d}"
    return texto


def parsear_hora_hhmm(texto_hora):
    """Parsea 'HH:MM' o 'HH:MM:SS' a timedelta."""
    for fmt in ("%H:%M", "%H:%M:%S"):
        try:
            dt = datetime.strptime(texto_hora.strip(), fmt)
            return timedelta(hours=dt.hour, minutes=dt.minute, seconds=dt.second)
        except ValueError:
            continue
    return None


@app.route("/")
def inicio():
    conexion = None
    cursor = None
    servicios = []
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor(dictionary=True)
        cursor.execute("""
            SELECT id_servicio, nombre, descripcion, duracion_minutos, precio
            FROM servicios
            WHERE activo = TRUE
            ORDER BY nombre ASC
        """)
        servicios = cursor.fetchall()
        return render_template("index.html", servicios=servicios)
    except mysql.connector.Error as error:
        return f"Error de conexión: {error}"
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()


@app.route("/registro", methods=["GET", "POST"])
def registro():
    if request.method == "POST":
        nombre = request.form["nombre"].strip()
        apellido = request.form["apellido"].strip()
        correo = request.form["correo"].strip().lower()
        telefono = request.form["telefono"].strip()
        contrasena = request.form["contrasena"]
        confirmar_contrasena = request.form["confirmar_contrasena"]

        if not nombre or not apellido or not correo or not contrasena:
            flash("Completa todos los campos obligatorios.")
            return redirect(url_for("registro"))

        if contrasena != confirmar_contrasena:
            flash("Las contraseñas no coinciden.")
            return redirect(url_for("registro"))

        contrasena_hash = generate_password_hash(contrasena)

        conexion = None
        cursor = None
        try:
            conexion = obtener_conexion()
            cursor = conexion.cursor()

            consulta = """
                INSERT INTO usuarios
                (nombre, apellido, correo, `contrasena`, telefono)
                VALUES (%s, %s, %s, %s, %s)
            """
            valores = (
                nombre,
                apellido,
                correo,
                contrasena_hash,
                telefono if telefono else None
            )
            cursor.execute(consulta, valores)
            conexion.commit()

            flash("¡Tu cuenta ha sido creada correctamente!")
            return redirect(url_for("login"))

        except mysql.connector.IntegrityError:
            if conexion:
                conexion.rollback()
            flash("Este correo electrónico ya está registrado.")
            return redirect(url_for("registro"))

        except mysql.connector.Error as error:
            if conexion:
                conexion.rollback()
            return f"Error al registrar el usuario: {error}"

        finally:
            if cursor:
                cursor.close()
            if conexion and conexion.is_connected():
                conexion.close()

    return render_template("registro.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        correo = request.form["correo"].strip().lower()
        contrasena = request.form["contrasena"]

        conexion = None
        cursor = None
        try:
            conexion = obtener_conexion()
            cursor = conexion.cursor(dictionary=True)

            consulta = """
                SELECT id_usuario, nombre, apellido, correo,
                       `contrasena`, rol
                FROM usuarios
                WHERE correo = %s
            """
            cursor.execute(consulta, (correo,))
            usuario = cursor.fetchone()

            if usuario and check_password_hash(usuario["contrasena"], contrasena):
                session["id_usuario"] = usuario["id_usuario"]
                session["nombre"] = usuario["nombre"]
                session["rol"] = usuario["rol"]

                flash("¡Bienvenida a BeautyTime!")
                if usuario["rol"] == "admin":
                    return redirect(url_for("admin_panel"))
                return redirect(url_for("cliente_panel"))

            else:
                flash("Correo electrónico o contraseña incorrectos.")
                return redirect(url_for("login"))

        except mysql.connector.Error as error:
            return f"Error al iniciar sesión: {error}"

        finally:
            if cursor:
                cursor.close()
            if conexion and conexion.is_connected():
                conexion.close()

    return render_template("login.html")


@app.route("/cerrar_sesion")
def cerrar_sesion():
    session.clear()
    flash("Has cerrado sesión correctamente.")
    return redirect(url_for("inicio"))

# ==========================================
# VISTA Y FLUJO DEL CLIENTE
# ==========================================

@app.route("/cliente")
@login_requerido
def cliente_panel():
    if session.get("rol") == "admin":
        return redirect(url_for("admin_panel"))

    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor(dictionary=True)

        cursor.execute("""
            SELECT id_servicio, nombre, descripcion, duracion_minutos, precio
            FROM servicios
            WHERE activo = TRUE
            ORDER BY nombre ASC
        """)
        servicios = cursor.fetchall()

        cursor.execute("""
            SELECT p.id_profesional, p.nombre, p.apellido, ps.id_servicio
            FROM profesionales p
            INNER JOIN profesionales_servicios ps
                ON p.id_profesional = ps.id_profesional
            INNER JOIN servicios s
                ON ps.id_servicio = s.id_servicio
            WHERE p.activo = TRUE AND s.activo = TRUE
            ORDER BY p.nombre ASC, p.apellido ASC
        """)
        asignaciones = cursor.fetchall()

        cursor.execute("""
            SELECT h.id_profesional, h.dia_semana, h.hora_inicio, h.hora_fin,
                   p.nombre, p.apellido
            FROM horarios h
            INNER JOIN profesionales p ON h.id_profesional = p.id_profesional
            WHERE h.activo = TRUE AND p.activo = TRUE
            ORDER BY p.nombre, p.apellido, FIELD(h.dia_semana,
                'lunes','martes','miercoles','jueves','viernes','sabado','domingo'),
                h.hora_inicio
        """)
        horarios = cursor.fetchall()

        cursor.execute("""
            SELECT c.id_cita, c.fecha, c.hora_inicio, c.hora_fin, c.estado,
                   s.nombre AS servicio_nombre, s.precio,
                   p.nombre AS prof_nombre, p.apellido AS prof_apellido
            FROM citas c
            INNER JOIN servicios s ON c.id_servicio = s.id_servicio
            INNER JOIN profesionales p ON c.id_profesional = p.id_profesional
            WHERE c.id_usuario = %s
            ORDER BY c.fecha DESC, c.hora_inicio DESC
        """, (session["id_usuario"],))
        mis_citas = cursor.fetchall()

        return render_template(
            "cliente.html",
            servicios=servicios,
            asignaciones=asignaciones,
            horarios=horarios,
            mis_citas=mis_citas
        )
    except mysql.connector.Error as error:
        flash(f"Error al cargar el panel de cliente: {error}")
        return redirect(url_for("inicio"))
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()


@app.route("/reservar", methods=["POST"])
@login_requerido
def reservar_cita():
    id_servicio = request.form.get("id_servicio", type=int)
    id_profesional = request.form.get("id_profesional", type=int)
    fecha_str = request.form.get("fecha", "").strip()
    hora_str = request.form.get("hora_inicio", "").strip()

    if not id_servicio or not id_profesional or not fecha_str or not hora_str:
        flash("Completa servicio, profesional, fecha y hora de inicio.")
        return redirect(url_for("cliente_panel"))

    try:
        fecha_obj = datetime.strptime(fecha_str, "%Y-%m-%d").date()
    except ValueError:
        flash("La fecha ingresada no es válida.")
        return redirect(url_for("cliente_panel"))

    inicio_td = parsear_hora_hhmm(hora_str)
    if inicio_td is None:
        flash("La hora de inicio no es válida.")
        return redirect(url_for("cliente_panel"))

    dia_semana = DIAS_SEMANA[fecha_obj.weekday()]

    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor(dictionary=True)

        # 1. Validar servicio activo y obtener duración
        cursor.execute("""
            SELECT id_servicio, duracion_minutos
            FROM servicios
            WHERE id_servicio = %s AND activo = TRUE
        """, (id_servicio,))
        servicio = cursor.fetchone()
        if not servicio:
            flash("El servicio seleccionado no está disponible.")
            return redirect(url_for("cliente_panel"))

        fin_td = inicio_td + timedelta(minutes=int(servicio["duracion_minutos"]))

        # 2. Validar profesional activo y asignado al servicio
        cursor.execute("""
            SELECT p.id_profesional
            FROM profesionales p
            INNER JOIN profesionales_servicios ps
                ON p.id_profesional = ps.id_profesional
            WHERE p.id_profesional = %s
              AND ps.id_servicio = %s
              AND p.activo = TRUE
        """, (id_profesional, id_servicio))
        if not cursor.fetchone():
            flash("El profesional seleccionado no realiza este servicio o no está activo.")
            return redirect(url_for("cliente_panel"))

        # 3. Validar que el rango [inicio_td, fin_td] esté dentro de un horario activo ese día
        cursor.execute("""
            SELECT hora_inicio, hora_fin
            FROM horarios
            WHERE id_profesional = %s
              AND dia_semana = %s
              AND activo = TRUE
        """, (id_profesional, dia_semana))
        bloques = cursor.fetchall()

        dentro_de_horario = any(
            a_timedelta(b["hora_inicio"]) <= inicio_td and fin_td <= a_timedelta(b["hora_fin"])
            for b in bloques
        )
        if not dentro_de_horario:
            flash(f"La hora elegida no está dentro del horario laboral del profesional para el {dia_semana}.")
            return redirect(url_for("cliente_panel"))

        # 4. Validar que no haya cruce con citas 'reservadas' del mismo profesional en esa fecha
        cursor.execute("""
            SELECT hora_inicio, hora_fin
            FROM citas
            WHERE id_profesional = %s
              AND fecha = %s
              AND estado = 'reservada'
        """, (id_profesional, fecha_obj))
        citas_existentes = cursor.fetchall()

        hay_cruce = any(
            inicio_td < a_timedelta(c["hora_fin"]) and fin_td > a_timedelta(c["hora_inicio"])
            for c in citas_existentes
        )
        if hay_cruce:
            flash("Ese horario se cruza con otra cita ya reservada. Elige otra hora.")
            return redirect(url_for("cliente_panel"))

        # 5. Guardar cita
        cursor.execute("""
            INSERT INTO citas
            (id_usuario, id_profesional, id_servicio, fecha, hora_inicio, hora_fin, estado)
            VALUES (%s, %s, %s, %s, %s, %s, 'reservada')
        """, (
            session["id_usuario"],
            id_profesional,
            id_servicio,
            fecha_obj,
            str(inicio_td),
            str(fin_td)
        ))
        conexion.commit()

        flash("¡Cita reservada con éxito!")
        return redirect(url_for("cliente_panel"))

    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al reservar la cita: {error}")
        return redirect(url_for("cliente_panel"))
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()


@app.route("/cancelar_cita/<int:id_cita>", methods=["POST"])
@login_requerido
def cancelar_cita(id_cita):
    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()

        cursor.execute("""
            UPDATE citas
            SET estado = 'cancelada'
            WHERE id_cita = %s
              AND id_usuario = %s
              AND estado = 'reservada'
        """, (id_cita, session["id_usuario"]))
        conexion.commit()

        if cursor.rowcount == 0:
            flash("No se pudo cancelar la cita (verifica que exista y esté reservada).")
        else:
            flash("Cita cancelada correctamente.")

        return redirect(url_for("cliente_panel"))
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al cancelar la cita: {error}")
        return redirect(url_for("cliente_panel"))
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()
            
            # ==========================================
# VISTA Y FLUJO DEL ADMINISTRADOR (CRUD)
# ==========================================

@app.route("/admin")
@admin_requerido
def admin_panel():
    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor(dictionary=True)

        cursor.execute("SELECT * FROM servicios ORDER BY id_servicio DESC")
        servicios = cursor.fetchall()

        cursor.execute("SELECT * FROM profesionales ORDER BY id_profesional DESC")
        profesionales = cursor.fetchall()

        cursor.execute("""
            SELECT ps.id_profesional, ps.id_servicio,
                   p.nombre AS prof_nombre, p.apellido AS prof_apellido,
                   s.nombre AS servicio_nombre
            FROM profesionales_servicios ps
            INNER JOIN profesionales p ON ps.id_profesional = p.id_profesional
            INNER JOIN servicios s ON ps.id_servicio = s.id_servicio
            ORDER BY p.nombre, s.nombre
        """)
        asignaciones = cursor.fetchall()

        cursor.execute("""
            SELECT h.id_horario, h.id_profesional, h.dia_semana,
                   h.hora_inicio, h.hora_fin, h.activo,
                   p.nombre AS prof_nombre, p.apellido AS prof_apellido
            FROM horarios h
            INNER JOIN profesionales p ON h.id_profesional = p.id_profesional
            ORDER BY p.nombre, FIELD(h.dia_semana,
                'lunes','martes','miercoles','jueves','viernes','sabado','domingo'),
                h.hora_inicio
        """)
        horarios = cursor.fetchall()
        for h in horarios:
            h["inicio_hm"] = formatear_hhmm(h["hora_inicio"])
            h["fin_hm"] = formatear_hhmm(h["hora_fin"])

        cursor.execute("""
            SELECT c.id_cita, c.fecha, c.hora_inicio, c.hora_fin, c.estado,
                   u.nombre AS cli_nombre, u.apellido AS cli_apellido, u.correo AS cli_correo,
                   p.nombre AS prof_nombre, p.apellido AS prof_apellido,
                   s.nombre AS servicio_nombre, s.precio
            FROM citas c
            INNER JOIN usuarios u ON c.id_usuario = u.id_usuario
            INNER JOIN profesionales p ON c.id_profesional = p.id_profesional
            INNER JOIN servicios s ON c.id_servicio = s.id_servicio
            ORDER BY c.fecha DESC, c.hora_inicio DESC
        """)
        citas = cursor.fetchall()

        return render_template(
            "admin.html",
            servicios=servicios,
            profesionales=profesionales,
            asignaciones=asignaciones,
            horarios=horarios,
            citas=citas
        )
    except mysql.connector.Error as error:
        flash(f"Error al cargar el panel de administrador: {error}")
        return redirect(url_for("inicio"))
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()


@app.route("/admin/servicios/crear", methods=["POST"])
@admin_requerido
def admin_crear_servicio():
    nombre = request.form.get("nombre", "").strip()
    descripcion = request.form.get("descripcion", "").strip()
    duracion = request.form.get("duracion_minutos", type=int)
    precio = request.form.get("precio", type=float)

    if not nombre or not duracion or duracion <= 0 or precio is None or precio < 0:
        flash("Datos de servicio inválidos (duración > 0 y precio >= 0).")
        return redirect(url_for("admin_panel"))

    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("""
            INSERT INTO servicios (nombre, descripcion, duracion_minutos, precio, activo)
            VALUES (%s, %s, %s, %s, TRUE)
        """, (nombre, descripcion or None, duracion, precio))
        conexion.commit()
        flash("Servicio creado correctamente.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al crear servicio: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/servicios/<int:id_servicio>/editar", methods=["POST"])
@admin_requerido
def admin_editar_servicio(id_servicio):
    nombre = request.form.get("nombre", "").strip()
    descripcion = request.form.get("descripcion", "").strip()
    duracion = request.form.get("duracion_minutos", type=int)
    precio = request.form.get("precio", type=float)

    if not nombre or not duracion or duracion <= 0 or precio is None or precio < 0:
        flash("Datos de servicio inválidos (duración > 0 y precio >= 0).")
        return redirect(url_for("admin_panel"))

    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("""
            UPDATE servicios
            SET nombre = %s, descripcion = %s, duracion_minutos = %s, precio = %s
            WHERE id_servicio = %s
        """, (nombre, descripcion or None, duracion, precio, id_servicio))
        conexion.commit()
        flash("Servicio actualizado correctamente.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al editar servicio: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/servicios/<int:id_servicio>/toggle", methods=["POST"])
@admin_requerido
def admin_toggle_servicio(id_servicio):
    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("""
            UPDATE servicios
            SET activo = NOT activo
            WHERE id_servicio = %s
        """, (id_servicio,))
        conexion.commit()
        flash("Estado del servicio actualizado.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al actualizar servicio: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/servicios/<int:id_servicio>/eliminar", methods=["POST"])
@admin_requerido
def admin_eliminar_servicio(id_servicio):
    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("DELETE FROM profesionales_servicios WHERE id_servicio = %s", (id_servicio,))
        cursor.execute("DELETE FROM servicios WHERE id_servicio = %s", (id_servicio,))
        conexion.commit()
        flash("Servicio eliminado correctamente.")
    except mysql.connector.IntegrityError:
        if conexion:
            conexion.rollback()
        flash("No se puede eliminar este servicio porque tiene citas registradas. Puedes desactivarlo.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al eliminar servicio: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/profesionales/crear", methods=["POST"])
@admin_requerido
def admin_crear_profesional():
    nombre = request.form.get("nombre", "").strip()
    apellido = request.form.get("apellido", "").strip()
    telefono = request.form.get("telefono", "").strip()
    correo = request.form.get("correo", "").strip().lower()

    if not nombre or not apellido:
        flash("Nombre y apellido del profesional son obligatorios.")
        return redirect(url_for("admin_panel"))

    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("""
            INSERT INTO profesionales (nombre, apellido, telefono, correo, activo)
            VALUES (%s, %s, %s, %s, TRUE)
        """, (
            nombre,
            apellido,
            telefono or None,
            correo or None
        ))
        conexion.commit()
        flash("Profesional registrado correctamente.")
    except mysql.connector.IntegrityError:
        if conexion:
            conexion.rollback()
        flash("Ese correo de profesional ya está registrado.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al registrar profesional: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/profesionales/<int:id_profesional>/editar", methods=["POST"])
@admin_requerido
def admin_editar_profesional(id_profesional):
    nombre = request.form.get("nombre", "").strip()
    apellido = request.form.get("apellido", "").strip()
    telefono = request.form.get("telefono", "").strip()
    correo = request.form.get("correo", "").strip().lower()

    if not nombre or not apellido:
        flash("Nombre y apellido del profesional son obligatorios.")
        return redirect(url_for("admin_panel"))

    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("""
            UPDATE profesionales
            SET nombre = %s, apellido = %s, telefono = %s, correo = %s
            WHERE id_profesional = %s
        """, (nombre, apellido, telefono or None, correo or None, id_profesional))
        conexion.commit()
        flash("Profesional actualizado correctamente.")
    except mysql.connector.IntegrityError:
        if conexion:
            conexion.rollback()
        flash("Ese correo de profesional ya está en uso.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al editar profesional: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/profesionales/<int:id_profesional>/toggle", methods=["POST"])
@admin_requerido
def admin_toggle_profesional(id_profesional):
    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("""
            UPDATE profesionales
            SET activo = NOT activo
            WHERE id_profesional = %s
        """, (id_profesional,))
        conexion.commit()
        flash("Estado del profesional actualizado.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al actualizar profesional: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/profesionales/<int:id_profesional>/eliminar", methods=["POST"])
@admin_requerido
def admin_eliminar_profesional(id_profesional):
    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("DELETE FROM profesionales_servicios WHERE id_profesional = %s", (id_profesional,))
        cursor.execute("DELETE FROM horarios WHERE id_profesional = %s", (id_profesional,))
        cursor.execute("DELETE FROM profesionales WHERE id_profesional = %s", (id_profesional,))
        conexion.commit()
        flash("Profesional eliminado correctamente.")
    except mysql.connector.IntegrityError:
        if conexion:
            conexion.rollback()
        flash("No se puede eliminar este profesional porque tiene citas registradas. Puedes desactivarlo.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al eliminar profesional: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/asignar_servicio", methods=["POST"])
@admin_requerido
def admin_asignar_servicio():
    id_profesional = request.form.get("id_profesional", type=int)
    ids_servicios = set(request.form.getlist("id_servicio", type=int))

    if not id_profesional or not ids_servicios:
        flash("Selecciona un profesional y al menos un servicio.")
        return redirect(url_for("admin_panel"))

    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.executemany("""
            INSERT IGNORE INTO profesionales_servicios (id_profesional, id_servicio)
            VALUES (%s, %s)
        """, [(id_profesional, id_servicio) for id_servicio in ids_servicios])
        conexion.commit()

        if len(ids_servicios) == 1:
            flash("Servicio asignado al profesional.")
        else:
            flash(f"{len(ids_servicios)} servicios asignados al profesional.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al asignar servicios: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/asignar_servicio/eliminar", methods=["POST"])
@admin_requerido
def admin_eliminar_asignacion():
    id_profesional = request.form.get("id_profesional", type=int)
    id_servicio = request.form.get("id_servicio", type=int)

    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("""
            DELETE FROM profesionales_servicios
            WHERE id_profesional = %s AND id_servicio = %s
        """, (id_profesional, id_servicio))
        conexion.commit()
        flash("Asignación eliminada.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al eliminar asignación: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/horarios/crear", methods=["POST"])
@admin_requerido
def admin_crear_horario():
    id_profesional = request.form.get("id_profesional", type=int)
    dia_semana = request.form.get("dia_semana", "").strip().lower()
    hora_inicio_str = request.form.get("hora_inicio", "").strip()
    hora_fin_str = request.form.get("hora_fin", "").strip()

    inicio_td = parsear_hora_hhmm(hora_inicio_str)
    fin_td = parsear_hora_hhmm(hora_fin_str)

    if not id_profesional or dia_semana not in DIAS_SEMANA or not inicio_td or not fin_td:
        flash("Completa profesional, día de la semana y horas válidas.")
        return redirect(url_for("admin_panel"))

    if fin_td <= inicio_td:
        flash("La hora de fin debe ser mayor que la hora de inicio.")
        return redirect(url_for("admin_panel"))

    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("""
            INSERT INTO horarios (id_profesional, dia_semana, hora_inicio, hora_fin, activo)
            VALUES (%s, %s, %s, %s, TRUE)
        """, (id_profesional, dia_semana, str(inicio_td), str(fin_td)))
        conexion.commit()
        flash("Horario agregado correctamente.")
    except mysql.connector.IntegrityError:
        if conexion:
            conexion.rollback()
        flash("Ya existe ese mismo bloque horario para este profesional y día.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al crear horario: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/horarios/<int:id_horario>/editar", methods=["POST"])
@admin_requerido
def admin_editar_horario(id_horario):
    dia_semana = request.form.get("dia_semana", "").strip().lower()
    hora_inicio_str = request.form.get("hora_inicio", "").strip()
    hora_fin_str = request.form.get("hora_fin", "").strip()

    inicio_td = parsear_hora_hhmm(hora_inicio_str)
    fin_td = parsear_hora_hhmm(hora_fin_str)

    if dia_semana not in DIAS_SEMANA or not inicio_td or not fin_td:
        flash("Completa día de la semana y horas válidas.")
        return redirect(url_for("admin_panel"))

    if fin_td <= inicio_td:
        flash("La hora de fin debe ser mayor que la hora de inicio.")
        return redirect(url_for("admin_panel"))

    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("""
            UPDATE horarios
            SET dia_semana = %s, hora_inicio = %s, hora_fin = %s
            WHERE id_horario = %s
        """, (dia_semana, str(inicio_td), str(fin_td), id_horario))
        conexion.commit()
        flash("Horario actualizado correctamente.")
    except mysql.connector.IntegrityError:
        if conexion:
            conexion.rollback()
        flash("Ya existe ese mismo bloque horario para este profesional y día.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al editar horario: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/horarios/<int:id_horario>/toggle", methods=["POST"])
@admin_requerido
def admin_toggle_horario(id_horario):
    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("""
            UPDATE horarios
            SET activo = NOT activo
            WHERE id_horario = %s
        """, (id_horario,))
        conexion.commit()
        flash("Estado del horario actualizado.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al actualizar horario: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/horarios/<int:id_horario>/eliminar", methods=["POST"])
@admin_requerido
def admin_eliminar_horario(id_horario):
    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("DELETE FROM horarios WHERE id_horario = %s", (id_horario,))
        conexion.commit()
        flash("Horario eliminado correctamente.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al eliminar horario: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


@app.route("/admin/citas/<int:id_cita>/estado", methods=["POST"])
@admin_requerido
def admin_estado_cita(id_cita):
    nuevo_estado = request.form.get("estado", "").strip()
    if nuevo_estado not in ("reservada", "cancelada", "completada"):
        flash("Estado de cita no válido.")
        return redirect(url_for("admin_panel"))

    conexion = None
    cursor = None
    try:
        conexion = obtener_conexion()
        cursor = conexion.cursor()
        cursor.execute("""
            UPDATE citas
            SET estado = %s
            WHERE id_cita = %s
        """, (nuevo_estado, id_cita))
        conexion.commit()
        flash("Estado de la cita actualizado.")
    except mysql.connector.Error as error:
        if conexion:
            conexion.rollback()
        flash(f"Error al actualizar cita: {error}")
    finally:
        if cursor:
            cursor.close()
        if conexion and conexion.is_connected():
            conexion.close()

    return redirect(url_for("admin_panel"))


if __name__ == "__main__":
    app.run(debug=True)