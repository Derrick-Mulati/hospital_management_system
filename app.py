import hmac
import os
import re
import secrets
import sqlite3
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from functools import wraps
from pathlib import Path

import click
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


ROOT = Path(__file__).resolve().parent
SCHEMA = ROOT / "schema.sql"
ROLES = ("admin", "clinician", "receptionist", "billing")
APPOINTMENT_STATUSES = ("scheduled", "checked_in", "completed", "cancelled")


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        DATABASE=os.environ.get(
            "DATABASE_PATH", os.path.join(app.instance_path, "hospital.sqlite3")
        ),
        CURRENCY=os.environ.get("CURRENCY", "USD"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "").lower() == "true",
        MAX_CONTENT_LENGTH=1024 * 1024,
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("Set SECRET_KEY to a long, random value before starting the app.")

    os.makedirs(app.instance_path, exist_ok=True)

    @app.before_request
    def open_database():
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
        g.db.execute("PRAGMA busy_timeout = 5000")
        initialize_database(g.db)

    @app.teardown_request
    def close_database(_error=None):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.context_processor
    def template_context():
        return {"currency": app.config["CURRENCY"]}

    def csrf_token():
        if "_csrf_token" not in session:
            session["_csrf_token"] = secrets.token_hex(32)
        return session["_csrf_token"]

    @app.before_request
    def protect_forms():
        if request.method == "POST":
            submitted = request.form.get("csrf_token", "")
            expected = session.get("_csrf_token", "")
            if not expected or not hmac.compare_digest(submitted, expected):
                abort(400, description="Invalid or missing form token. Reload the page and try again.")

    app.jinja_env.globals["csrf_token"] = csrf_token

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login", next=request.path))
            return view(*args, **kwargs)

        return wrapped

    def roles_required(*roles):
        def decorate(view):
            @wraps(view)
            @login_required
            def wrapped(*args, **kwargs):
                if session.get("role") not in roles:
                    abort(403)
                return view(*args, **kwargs)

            return wrapped

        return decorate

    def audit(action, entity_type, entity_id):
        g.db.execute(
            "INSERT INTO audit_log (actor_id, action, entity_type, entity_id) VALUES (?, ?, ?, ?)",
            (session["user_id"], action, entity_type, str(entity_id)),
        )

    def required_text(name, label, maximum=200):
        value = request.form.get(name, "").strip()
        if not value:
            raise ValueError("{} is required.".format(label))
        if len(value) > maximum:
            raise ValueError("{} must be {} characters or fewer.".format(label, maximum))
        return value

    @app.route("/login", methods=("GET", "POST"))
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            user = g.db.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ? AND active = 1",
                (username,),
            ).fetchone()
            if user and check_password_hash(user["password_hash"], password):
                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]
                session["_csrf_token"] = secrets.token_hex(32)
                destination = request.args.get("next", "")
                if (
                    not destination.startswith("/")
                    or destination.startswith("//")
                    or "\\" in destination
                ):
                    destination = url_for("dashboard")
                return redirect(destination)
            flash("Invalid username or password.", "error")
        return render_template("login.html")

    @app.post("/logout")
    @login_required
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def dashboard():
        counts = {
            "patients": g.db.execute("SELECT COUNT(*) FROM patients").fetchone()[0],
            "appointments": g.db.execute(
                "SELECT COUNT(*) FROM appointments WHERE date(appointment_at) = date('now', 'localtime') "
                "AND status != 'cancelled'"
            ).fetchone()[0],
            "open_invoices": g.db.execute(
                "SELECT COUNT(*) FROM invoices WHERE status = 'unpaid'"
            ).fetchone()[0],
        }
        appointments = g.db.execute(
            """SELECT a.id, a.appointment_at, a.status, p.id AS patient_id,
                      p.first_name, p.last_name, u.username AS clinician
               FROM appointments a JOIN patients p ON p.id = a.patient_id
               LEFT JOIN users u ON u.id = a.clinician_id
               WHERE a.appointment_at >= datetime('now', 'localtime', '-1 day')
                 AND a.status != 'cancelled'
               ORDER BY a.appointment_at LIMIT 8"""
        ).fetchall()
        return render_template("dashboard.html", counts=counts, appointments=appointments)

    @app.get("/patients")
    @roles_required("admin", "clinician", "receptionist", "billing")
    def patients():
        search = request.args.get("q", "").strip()[:100]
        rows = g.db.execute(
            """SELECT id, first_name, last_name, date_of_birth, phone
               FROM patients
               WHERE (? = '' OR first_name LIKE ? OR last_name LIKE ? OR phone LIKE ?)
               ORDER BY last_name, first_name LIMIT 100""",
            (search, "%" + search + "%", "%" + search + "%", "%" + search + "%"),
        ).fetchall()
        return render_template("patients.html", patients=rows, search=search)

    @app.route("/patients/new", methods=("GET", "POST"))
    @roles_required("admin", "receptionist")
    def new_patient():
        if request.method == "POST":
            try:
                first_name = required_text("first_name", "First name", 100)
                last_name = required_text("last_name", "Last name", 100)
                date_of_birth = required_text("date_of_birth", "Date of birth", 10)
                birth_date = datetime.strptime(date_of_birth, "%Y-%m-%d").date()
                if birth_date > date.today():
                    raise ValueError("Date of birth cannot be in the future.")
                phone = request.form.get("phone", "").strip()[:40]
                email = request.form.get("email", "").strip()[:254]
                sex = request.form.get("sex", "").strip()
                if sex not in ("", "female", "male", "intersex", "unknown", "not_recorded"):
                    raise ValueError("Choose a valid value for sex.")
                cursor = g.db.execute(
                    """INSERT INTO patients
                       (first_name, last_name, date_of_birth, sex, phone, email, address,
                        emergency_contact)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        first_name,
                        last_name,
                        date_of_birth,
                        sex,
                        phone,
                        email,
                        request.form.get("address", "").strip()[:500],
                        request.form.get("emergency_contact", "").strip()[:200],
                    ),
                )
                audit("created", "patient", cursor.lastrowid)
                g.db.commit()
                flash("Patient record created.", "success")
                return redirect(url_for("patient_detail", patient_id=cursor.lastrowid))
            except ValueError as error:
                flash(str(error), "error")
        return render_template("patient_form.html")

    @app.get("/patients/<int:patient_id>")
    @roles_required("admin", "clinician", "receptionist", "billing")
    def patient_detail(patient_id):
        patient = g.db.execute(
            "SELECT * FROM patients WHERE id = ?", (patient_id,)
        ).fetchone()
        if patient is None:
            abort(404)
        appointments = g.db.execute(
            """SELECT a.*, u.username AS clinician
               FROM appointments a LEFT JOIN users u ON u.id = a.clinician_id
               WHERE a.patient_id = ? ORDER BY a.appointment_at DESC LIMIT 20""",
            (patient_id,),
        ).fetchall()
        encounters = g.db.execute(
            """SELECT e.*, u.username AS clinician FROM encounters e
               JOIN users u ON u.id = e.clinician_id
               WHERE e.patient_id = ? ORDER BY e.created_at DESC LIMIT 20""",
            (patient_id,),
        ).fetchall()
        invoices = g.db.execute(
            "SELECT * FROM invoices WHERE patient_id = ? ORDER BY created_at DESC LIMIT 20",
            (patient_id,),
        ).fetchall()
        return render_template(
            "patient_detail.html",
            patient=patient,
            appointments=appointments,
            encounters=encounters,
            invoices=invoices,
        )

    @app.get("/appointments")
    @roles_required("admin", "clinician", "receptionist")
    def appointments():
        rows = g.db.execute(
            """SELECT a.*, p.first_name, p.last_name, u.username AS clinician
               FROM appointments a JOIN patients p ON p.id = a.patient_id
               LEFT JOIN users u ON u.id = a.clinician_id
               ORDER BY a.appointment_at DESC LIMIT 200"""
        ).fetchall()
        return render_template("appointments.html", appointments=rows)

    @app.route("/appointments/new", methods=("GET", "POST"))
    @roles_required("admin", "receptionist")
    def new_appointment():
        patients_list = g.db.execute(
            "SELECT id, first_name, last_name FROM patients ORDER BY last_name, first_name"
        ).fetchall()
        clinicians = g.db.execute(
            "SELECT id, username FROM users WHERE role = 'clinician' AND active = 1 ORDER BY username"
        ).fetchall()
        if request.method == "POST":
            try:
                patient_id = int(request.form.get("patient_id", ""))
                appointment_at = datetime.strptime(
                    required_text("appointment_at", "Appointment date and time", 16),
                    "%Y-%m-%dT%H:%M",
                )
                reason = required_text("reason", "Reason for visit", 300)
                patient_exists = g.db.execute(
                    "SELECT 1 FROM patients WHERE id = ?", (patient_id,)
                ).fetchone()
                if not patient_exists:
                    raise ValueError("Select an existing patient.")
                clinician_id = request.form.get("clinician_id") or None
                if clinician_id:
                    clinician_id = int(clinician_id)
                    clinician = g.db.execute(
                        "SELECT 1 FROM users WHERE id = ? AND role = 'clinician' AND active = 1",
                        (clinician_id,),
                    ).fetchone()
                    if not clinician:
                        raise ValueError("Select an active clinician.")
                cursor = g.db.execute(
                    """INSERT INTO appointments
                       (patient_id, clinician_id, appointment_at, reason, status, created_by)
                       VALUES (?, ?, ?, ?, 'scheduled', ?)""",
                    (
                        patient_id,
                        clinician_id,
                        appointment_at.strftime("%Y-%m-%d %H:%M:%S"),
                        reason,
                        session["user_id"],
                    ),
                )
                audit("created", "appointment", cursor.lastrowid)
                g.db.commit()
                flash("Appointment scheduled.", "success")
                return redirect(url_for("appointments"))
            except (ValueError, TypeError):
                flash("Enter a valid patient, clinician, date, time, and reason.", "error")
        return render_template(
            "appointment_form.html", patients=patients_list, clinicians=clinicians
        )

    @app.post("/appointments/<int:appointment_id>/status")
    @roles_required("admin", "receptionist")
    def update_appointment_status(appointment_id):
        status = request.form.get("status", "")
        appointment = g.db.execute(
            "SELECT id, patient_id, status FROM appointments WHERE id = ?", (appointment_id,)
        ).fetchone()
        if appointment is None:
            abort(404)
        allowed_transitions = {
            "scheduled": ("checked_in", "cancelled"),
            "checked_in": ("cancelled",),
        }
        if status not in APPOINTMENT_STATUSES or status not in allowed_transitions.get(
            appointment["status"], ()
        ):
            abort(400, description="Invalid appointment status transition.")
        g.db.execute(
            "UPDATE appointments SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            (status, appointment_id),
        )
        audit("status_changed_to_" + status, "appointment", appointment_id)
        g.db.commit()
        flash("Appointment status updated.", "success")
        return redirect(url_for("patient_detail", patient_id=appointment["patient_id"]))

    @app.route("/appointments/<int:appointment_id>/encounter", methods=("GET", "POST"))
    @roles_required("admin", "clinician")
    def new_encounter(appointment_id):
        appointment = g.db.execute(
            """SELECT a.*, p.first_name, p.last_name FROM appointments a
               JOIN patients p ON p.id = a.patient_id WHERE a.id = ?""",
            (appointment_id,),
        ).fetchone()
        if appointment is None:
            abort(404)
        if appointment["status"] == "cancelled":
            abort(400, description="Cannot document an encounter for a cancelled appointment.")
        existing = g.db.execute(
            "SELECT id FROM encounters WHERE appointment_id = ?", (appointment_id,)
        ).fetchone()
        if existing:
            flash("An encounter is already documented for this appointment.", "error")
            return redirect(url_for("patient_detail", patient_id=appointment["patient_id"]))
        if request.method == "POST":
            try:
                summary = required_text("summary", "Clinical note", 10000)
                diagnosis = request.form.get("diagnosis", "").strip()[:1000]
                plan = request.form.get("plan", "").strip()[:5000]
                g.db.execute(
                    """INSERT INTO encounters
                       (appointment_id, patient_id, clinician_id, summary, diagnosis, plan)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        appointment_id,
                        appointment["patient_id"],
                        session["user_id"],
                        summary,
                        diagnosis,
                        plan,
                    ),
                )
                g.db.execute(
                    "UPDATE appointments SET status = 'completed', updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (appointment_id,),
                )
                audit("created", "encounter", appointment_id)
                g.db.commit()
                flash("Encounter saved.", "success")
                return redirect(
                    url_for("patient_detail", patient_id=appointment["patient_id"])
                )
            except ValueError as error:
                flash(str(error), "error")
        return render_template("encounter_form.html", appointment=appointment)

    @app.get("/billing")
    @roles_required("admin", "billing")
    def billing():
        invoices = g.db.execute(
            """SELECT i.*, p.first_name, p.last_name FROM invoices i
               JOIN patients p ON p.id = i.patient_id
               ORDER BY i.created_at DESC LIMIT 200"""
        ).fetchall()
        patients_list = g.db.execute(
            "SELECT id, first_name, last_name FROM patients ORDER BY last_name, first_name"
        ).fetchall()
        return render_template("billing.html", invoices=invoices, patients=patients_list)

    @app.post("/billing")
    @roles_required("admin", "billing")
    def create_invoice():
        try:
            patient_id = int(request.form.get("patient_id", ""))
            description = required_text("description", "Description", 300)
            amount = Decimal(required_text("amount", "Amount", 20))
            if not amount.is_finite() or amount <= 0 or amount > Decimal("99999999.99"):
                raise ValueError()
            amount_cents = int((amount * 100).quantize(Decimal("1")))
            if not g.db.execute(
                "SELECT 1 FROM patients WHERE id = ?", (patient_id,)
            ).fetchone():
                raise ValueError()
        except (ValueError, InvalidOperation, TypeError):
            flash("Enter an existing patient, a description, and a valid positive amount.", "error")
            return redirect(url_for("billing"))
        cursor = g.db.execute(
            """INSERT INTO invoices (patient_id, created_by, description, amount_cents, status)
               VALUES (?, ?, ?, ?, 'unpaid')""",
            (patient_id, session["user_id"], description, amount_cents),
        )
        audit("created", "invoice", cursor.lastrowid)
        g.db.commit()
        flash("Invoice created.", "success")
        return redirect(url_for("billing"))

    @app.post("/billing/<int:invoice_id>/paid")
    @roles_required("admin", "billing")
    def mark_invoice_paid(invoice_id):
        cursor = g.db.execute(
            """UPDATE invoices SET status = 'paid', paid_at = CURRENT_TIMESTAMP
               WHERE id = ? AND status = 'unpaid'""",
            (invoice_id,),
        )
        if cursor.rowcount == 0:
            abort(404, description="Unpaid invoice not found.")
        audit("marked_paid", "invoice", invoice_id)
        g.db.commit()
        flash("Invoice marked as paid.", "success")
        return redirect(url_for("billing"))

    @app.cli.command("create-user")
    @click.argument("username")
    @click.option("--role", type=click.Choice(ROLES), required=True)
    def create_user(username, role):
        """Create a staff login account. Password is requested interactively."""
        import getpass

        username = username.strip()
        if not re.fullmatch(r"[A-Za-z0-9._-]{3,80}", username):
            raise click.ClickException("Username must be 3-80 characters: letters, digits, dot, _ or -.")
        password = getpass.getpass("Password (minimum 12 characters): ")
        confirmation = getpass.getpass("Confirm password: ")
        if len(password) < 12:
            raise click.ClickException("Password must contain at least 12 characters.")
        if password != confirmation:
            raise click.ClickException("Passwords do not match.")
        db = sqlite3.connect(app.config["DATABASE"])
        try:
            initialize_database(db)
            db.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, generate_password_hash(password, method="pbkdf2:sha256:600000"), role),
            )
            db.commit()
        except sqlite3.IntegrityError:
            raise click.ClickException("That username already exists.")
        finally:
            db.close()
        click.echo("Created {} account '{}'.".format(role, username))

    @app.cli.command("init-db")
    def init_db_command():
        """Create the database tables if they do not exist."""
        db = sqlite3.connect(app.config["DATABASE"])
        try:
            initialize_database(db)
            click.echo("Database initialized.")
        finally:
            db.close()

    return app


def initialize_database(db):
    with SCHEMA.open("r", encoding="utf-8") as schema_file:
        db.executescript(schema_file.read())


app = create_app()
