import os
import psycopg2
import psycopg2.extras

from datetime import datetime
from zoneinfo import ZoneInfo
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, jsonify, abort
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


# =========================================
# APP CONFIGURATION
# =========================================

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-key")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=True,
    PERMANENT_SESSION_LIFETIME=86400
)

DATABASE_URL = os.environ.get("DATABASE_URL")
ADMIN_ID = os.environ.get("ADMIN_ID", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "Admin@123")
IST = ZoneInfo("Asia/Kolkata")


# =========================================
# DATABASE CONNECTION
# =========================================

def get_db():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL environment variable is missing")

    return psycopg2.connect(
        DATABASE_URL,
        cursor_factory=psycopg2.extras.RealDictCursor,
        sslmode="require"
    )


def db_execute(query, params=None, fetchone=False, fetchall=False):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(query, params or ())
            result = None

            if fetchone:
                result = cur.fetchone()
            elif fetchall:
                result = cur.fetchall()

        conn.commit()
        return result

    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# =========================================
# DATABASE INITIALIZATION + SAFE MIGRATION
# =========================================

def init_db():
    conn = get_db()

    try:
        cur = conn.cursor()

        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                user_id VARCHAR(100) UNIQUE NOT NULL,
                name VARCHAR(150) NOT NULL,
                password TEXT NOT NULL,
                role VARCHAR(30) NOT NULL DEFAULT 'employee',
                mobile VARCHAR(30),
                department VARCHAR(100),
                active BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS attendance (
                id SERIAL PRIMARY KEY,
                user_id VARCHAR(100) NOT NULL,
                date DATE NOT NULL,
                check_in TIMESTAMP,
                check_out TIMESTAMP,
                status VARCHAR(30) DEFAULT 'Present',
                UNIQUE(user_id, date)
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS leaves (
                id SERIAL PRIMARY KEY,
                user_id VARCHAR(100) NOT NULL,
                leave_type VARCHAR(100),
                start_date DATE NOT NULL,
                end_date DATE NOT NULL,
                reason TEXT,
                status VARCHAR(30) DEFAULT 'Pending',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS locations (
                id SERIAL PRIMARY KEY,
                user_id VARCHAR(100) NOT NULL,
                latitude DOUBLE PRECISION NOT NULL,
                longitude DOUBLE PRECISION NOT NULL,
                recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Add columns that may be missing in an older database.
        cur.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS mobile VARCHAR(30)
        """)
        cur.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS department VARCHAR(100)
        """)
        cur.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS active BOOLEAN DEFAULT TRUE
        """)
        cur.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        """)

        # IMPORTANT: Safely convert legacy INTEGER active to BOOLEAN.
        # Drop the old INTEGER default first; otherwise PostgreSQL cannot
        # cast that default automatically while changing the column type.
        # Existing 1 values become TRUE; 0 values become FALSE.
        cur.execute("""
            DO $$
            BEGIN
                IF EXISTS (
                    SELECT 1
                    FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'users'
                      AND column_name = 'active'
                      AND data_type IN ('integer', 'smallint', 'bigint')
                ) THEN
                    ALTER TABLE users
                    ALTER COLUMN active DROP DEFAULT;

                    ALTER TABLE users
                    ALTER COLUMN active TYPE BOOLEAN
                    USING (active <> 0);
                END IF;
            END $$;
        """)

        cur.execute("""
            ALTER TABLE users
            ALTER COLUMN active SET DEFAULT TRUE
        """)
        cur.execute("""
            UPDATE users SET active = TRUE WHERE active IS NULL
        """)

        cur.execute("""
            CREATE INDEX IF NOT EXISTS idx_locations_user_time
            ON locations(user_id, recorded_at DESC)
        """)
        cur.execute("""
            CREATE INDEX IF NOT EXISTS idx_attendance_date
            ON attendance(date)
        """)

        # Create default admin only when it does not already exist.
        cur.execute(
            "SELECT id FROM users WHERE user_id = %s",
            (ADMIN_ID,)
        )
        if not cur.fetchone():
            cur.execute("""
                INSERT INTO users
                    (user_id, name, password, role, active)
                VALUES (%s, %s, %s, 'admin', TRUE)
            """, (
                ADMIN_ID,
                "Administrator",
                generate_password_hash(ADMIN_PASSWORD)
            ))

        conn.commit()

    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# =========================================
# TIME HELPERS
# =========================================

def current_time():
    return datetime.now(IST).replace(tzinfo=None)


def today_date():
    return current_time().date()


# =========================================
# LOGIN DECORATORS
# =========================================

def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return func(*args, **kwargs)
    return wrapper


def admin_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if session.get("role") != "admin":
            abort(403)
        return func(*args, **kwargs)
    return wrapper


def employee_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if session.get("role") != "employee":
            abort(403)
        return func(*args, **kwargs)
    return wrapper


# =========================================
# LOGIN / LOGOUT
# =========================================

@app.route("/")
def index():
    if session.get("role") == "admin":
        return redirect(url_for("admin_dashboard"))
    if session.get("role") == "employee":
        return redirect(url_for("employee_dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user_id = request.form.get("user_id", "").strip()
        password = request.form.get("password", "")

        user = db_execute("""
            SELECT *
            FROM users
            WHERE user_id = %s
        """, (user_id,), fetchone=True)

        if (
            user
            and user.get("active") is True
            and check_password_hash(user["password"], password)
        ):
            session.clear()
            session.permanent = True
            session["user_id"] = user["user_id"]
            session["name"] = user["name"]
            session["role"] = user["role"]

            if user["role"] == "admin":
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("employee_dashboard"))

        flash("Invalid User ID or Password", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# =========================================
# ADMIN DASHBOARD
# =========================================

@app.route("/admin/dashboard")
@login_required
@admin_required
def admin_dashboard():
    today = today_date()

    total_employees = db_execute("""
        SELECT COUNT(*) AS total
        FROM users
        WHERE role = 'employee'
    """, fetchone=True)["total"]

    active_employees = db_execute("""
        SELECT COUNT(*) AS total
        FROM users
        WHERE role = 'employee' AND active = TRUE
    """, fetchone=True)["total"]

    present_today = db_execute("""
        SELECT COUNT(*) AS total
        FROM attendance
        WHERE date = %s AND status = 'Present'
    """, (today,), fetchone=True)["total"]

    absent_today = max(active_employees - present_today, 0)

    pending_leaves = db_execute("""
        SELECT COUNT(*) AS total
        FROM leaves
        WHERE status = 'Pending'
    """, fetchone=True)["total"]

    recent_employees = db_execute("""
        SELECT
            u.user_id AS employee_id,
            u.name,
            u.department,
            a.check_in,
            COALESCE(a.status, 'Absent') AS status
        FROM users u
        LEFT JOIN attendance a
            ON a.user_id = u.user_id AND a.date = %s
        WHERE u.role = 'employee'
        ORDER BY a.check_in DESC NULLS LAST
        LIMIT 20
    """, (today,), fetchall=True)

    return render_template(
        "admin_dashboard.html",
        total_employees=total_employees,
        active_employees=active_employees,
        present_today=present_today,
        absent_today=absent_today,
        pending_leaves=pending_leaves,
        recent_employees=recent_employees
    )


# =========================================
# EMPLOYEE DASHBOARD
# =========================================

@app.route("/employee/dashboard")
@login_required
@employee_required
def employee_dashboard():
    uid = session["user_id"]
    today = today_date()

    present_days = db_execute("""
        SELECT COUNT(*) AS total
        FROM attendance
        WHERE user_id = %s
          AND status = 'Present'
          AND date_trunc('month', date::timestamp)
              = date_trunc('month', %s::timestamp)
    """, (uid, today), fetchone=True)["total"]

    absent_days = db_execute("""
        SELECT COUNT(*) AS total
        FROM attendance
        WHERE user_id = %s
          AND status = 'Absent'
          AND date_trunc('month', date::timestamp)
              = date_trunc('month', %s::timestamp)
    """, (uid, today), fetchone=True)["total"]

    pending_requests = db_execute("""
        SELECT COUNT(*) AS total
        FROM leaves
        WHERE user_id = %s AND status = 'Pending'
    """, (uid,), fetchone=True)["total"]

    today_record = db_execute("""
        SELECT *
        FROM attendance
        WHERE user_id = %s AND date = %s
    """, (uid, today), fetchone=True)

    today_status = today_record["status"] if today_record else "Not Marked"
    check_in_time = (
        today_record["check_in"].strftime("%I:%M %p")
        if today_record and today_record["check_in"] else "--:--"
    )
    check_out_time = (
        today_record["check_out"].strftime("%I:%M %p")
        if today_record and today_record["check_out"] else "--:--"
    )

    recent_leaves = db_execute("""
        SELECT *
        FROM leaves
        WHERE user_id = %s
        ORDER BY created_at DESC
        LIMIT 5
    """, (uid,), fetchall=True)

    attendance_history = db_execute("""
        SELECT *
        FROM attendance
        WHERE user_id = %s
        ORDER BY date DESC
        LIMIT 10
    """, (uid,), fetchall=True)

    return render_template(
        "employee_dashboard.html",
        employee_name=session.get("name"),
        present_days=present_days,
        absent_days=absent_days,
        leave_balance=8,
        pending_requests=pending_requests,
        today_status=today_status,
        check_in_time=check_in_time,
        check_out_time=check_out_time,
        recent_leaves=recent_leaves,
        attendance_history=attendance_history
    )


# =========================================
# EMPLOYEE CHECK-IN / CHECK-OUT
# =========================================

@app.route("/employee/check-in", methods=["POST"])
@login_required
@employee_required
def check_in():
    uid = session["user_id"]
    today = today_date()

    existing = db_execute("""
        SELECT *
        FROM attendance
        WHERE user_id = %s AND date = %s
    """, (uid, today), fetchone=True)

    if existing:
        flash("Attendance already marked today.", "warning")
    else:
        db_execute("""
            INSERT INTO attendance (user_id, date, check_in, status)
            VALUES (%s, %s, %s, 'Present')
            ON CONFLICT (user_id, date) DO NOTHING
        """, (uid, today, current_time()))
        flash("Check-in successful!", "success")

    return redirect(url_for("employee_dashboard"))


@app.route("/employee/check-out", methods=["POST"])
@login_required
@employee_required
def check_out():
    uid = session["user_id"]
    today = today_date()

    record = db_execute("""
        SELECT *
        FROM attendance
        WHERE user_id = %s AND date = %s
    """, (uid, today), fetchone=True)

    if not record:
        flash("Please check-in first.", "warning")
    elif record["check_out"]:
        flash("You have already checked out.", "warning")
    else:
        db_execute("""
            UPDATE attendance
            SET check_out = %s
            WHERE user_id = %s AND date = %s
        """, (current_time(), uid, today))
        flash("Check-out successful!", "success")

    return redirect(url_for("employee_dashboard"))


# =========================================
# ATTENDANCE PAGES
# =========================================

@app.route("/my-attendance")
@login_required
@employee_required
def my_attendance():
    records = db_execute("""
        SELECT *
        FROM attendance
        WHERE user_id = %s
        ORDER BY date DESC
    """, (session["user_id"],), fetchall=True)

    return render_template("page.html", title="My Attendance", records=records)


@app.route("/attendance")
@login_required
@admin_required
def attendance():
    records = db_execute("""
        SELECT a.*, u.name, u.department
        FROM attendance a
        LEFT JOIN users u ON u.user_id = a.user_id
        ORDER BY a.date DESC
        LIMIT 200
    """, fetchall=True)

    return render_template("page.html", title="Attendance", records=records)


# =========================================
# LEAVE MANAGEMENT
# =========================================

@app.route("/apply-leave", methods=["GET", "POST"])
@login_required
@employee_required
def apply_leave():
    if request.method == "POST":
        leave_type = request.form.get("leave_type")
        start_date = request.form.get("start_date")
        end_date = request.form.get("end_date")
        reason = request.form.get("reason")

        if not all([leave_type, start_date, end_date, reason]):
            flash("Please fill all fields.", "danger")
        elif end_date < start_date:
            flash("Invalid leave date range.", "danger")
        else:
            db_execute("""
                INSERT INTO leaves
                    (user_id, leave_type, start_date, end_date, reason)
                VALUES (%s, %s, %s, %s, %s)
            """, (session["user_id"], leave_type, start_date, end_date, reason))
            flash("Leave application submitted.", "success")
            return redirect(url_for("leave_history"))

    return render_template("page.html", title="Apply Leave")


@app.route("/leave-history")
@login_required
@employee_required
def leave_history():
    records = db_execute("""
        SELECT *
        FROM leaves
        WHERE user_id = %s
        ORDER BY created_at DESC
    """, (session["user_id"],), fetchall=True)

    return render_template("page.html", title="Leave History", records=records)


@app.route("/leave-management")
@login_required
@admin_required
def leave_management():
    records = db_execute("""
        SELECT l.*, u.name, u.department
        FROM leaves l
        LEFT JOIN users u ON u.user_id = l.user_id
        ORDER BY l.created_at DESC
    """, fetchall=True)

    return render_template("page.html", title="Leave Management", records=records)


@app.route("/leave/<int:leave_id>/<action>", methods=["POST"])
@login_required
@admin_required
def update_leave(leave_id, action):
    if action not in ["approve", "reject"]:
        abort(400)

    status = "Approved" if action == "approve" else "Rejected"
    db_execute("UPDATE leaves SET status = %s WHERE id = %s", (status, leave_id))
    flash("Leave " + status, "success")
    return redirect(url_for("leave_management"))


# =========================================
# EMPLOYEE GPS LOCATION API
# =========================================

@app.route("/api/location", methods=["POST"])
@login_required
@employee_required
def save_location():
    uid = session["user_id"]
    data = request.get_json(silent=True) or {}

    latitude = data.get("latitude")
    longitude = data.get("longitude")

    if latitude is None or longitude is None:
        return jsonify(success=False, message="Location coordinates missing"), 400

    try:
        latitude = float(latitude)
        longitude = float(longitude)
    except (TypeError, ValueError):
        return jsonify(success=False, message="Invalid coordinates"), 400

    if not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
        return jsonify(success=False, message="Coordinates out of range"), 400

    attendance_record = db_execute("""
        SELECT check_in, check_out
        FROM attendance
        WHERE user_id = %s AND date = %s
    """, (uid, today_date()), fetchone=True)

    if (
        not attendance_record
        or not attendance_record["check_in"]
        or attendance_record["check_out"] is not None
    ):
        return jsonify(success=False, message="Location tracking is not active"), 403

    db_execute("""
        INSERT INTO locations (user_id, latitude, longitude, recorded_at)
        VALUES (%s, %s, %s, %s)
    """, (uid, latitude, longitude, current_time()))

    return jsonify(success=True, message="Location updated"), 200


# =========================================
# ADMIN LIVE LOCATION JSON API
# Admin dashboard should poll this endpoint every 10-15 seconds.
# =========================================

@app.route("/api/admin/live-locations", methods=["GET"])
@login_required
@admin_required
def admin_live_locations():
    today = today_date()

    rows = db_execute("""
        SELECT
            u.user_id AS employee_id,
            u.user_id,
            u.name,
            latest.latitude,
            latest.longitude,
            latest.recorded_at
        FROM users u
        JOIN attendance a
          ON a.user_id = u.user_id
         AND a.date = %s
        LEFT JOIN LATERAL (
            SELECT l.latitude, l.longitude, l.recorded_at
            FROM locations l
            WHERE l.user_id = u.user_id
              AND l.recorded_at::date = %s
            ORDER BY l.recorded_at DESC
            LIMIT 1
        ) AS latest ON TRUE
        WHERE u.role = 'employee'
          AND u.active = TRUE
          AND a.check_in IS NOT NULL
          AND a.check_out IS NULL
        ORDER BY u.name
    """, (today, today), fetchall=True)

    result = []
    for row in rows:
        recorded_at = row["recorded_at"]
        result.append({
            "employee_id": row["employee_id"],
            "user_id": row["user_id"],
            "name": row["name"],
            "latitude": row["latitude"],
            "longitude": row["longitude"],
            "recorded_at": (
                recorded_at.strftime("%Y-%m-%d %H:%M:%S")
                if recorded_at else None
            ),
            "location_available": (
                row["latitude"] is not None and row["longitude"] is not None
            )
        })

    response = jsonify(result)
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


@app.route("/live-location")
@login_required
@admin_required
def live_location():
    locations = db_execute("""
        SELECT DISTINCT ON (l.user_id)
            l.user_id,
            u.name,
            l.latitude,
            l.longitude,
            l.recorded_at
        FROM locations l
        JOIN users u ON u.user_id = l.user_id
        JOIN attendance a ON a.user_id = l.user_id
        WHERE a.date = %s
          AND a.check_in IS NOT NULL
          AND a.check_out IS NULL
        ORDER BY l.user_id, l.recorded_at DESC
    """, (today_date(),), fetchall=True)

    return render_template("page.html", title="Live Location", records=locations)


# =========================================
# LOCATION HISTORY
# =========================================

@app.route("/location-history")
@login_required
@admin_required
def location_history():
    records = db_execute("""
        SELECT l.*, u.name, u.department
        FROM locations l
        JOIN users u ON u.user_id = l.user_id
        ORDER BY l.recorded_at DESC
        LIMIT 500
    """, fetchall=True)

    return render_template("page.html", title="Location History", records=records)


# =========================================
# EMPLOYEE MANAGEMENT
# =========================================

@app.route("/employees")
@login_required
@admin_required
def employees():
    records = db_execute("""
        SELECT *
        FROM users
        WHERE role = 'employee'
        ORDER BY created_at DESC
    """, fetchall=True)

    return render_template("page.html", title="Employees", records=records)


@app.route("/employees/add", methods=["GET", "POST"])
@login_required
@admin_required
def add_employee():
    if request.method == "POST":
        employee_id = request.form.get("employee_id", "").strip()
        name = request.form.get("name", "").strip()
        password = request.form.get("password", "")
        mobile = request.form.get("mobile", "").strip()
        department = request.form.get("department", "").strip()

        if not employee_id or not name or not password:
            flash("Employee ID, name and password are required.", "danger")
        else:
            try:
                db_execute("""
                    INSERT INTO users
                        (user_id, name, password, role, mobile, department, active)
                    VALUES (%s, %s, %s, 'employee', %s, %s, TRUE)
                """, (
                    employee_id,
                    name,
                    generate_password_hash(password),
                    mobile,
                    department
                ))
                flash("Employee created successfully.", "success")
                return redirect(url_for("employees"))
            except psycopg2.errors.UniqueViolation:
                flash("Employee ID already exists.", "danger")

    return render_template("page.html", title="Add Employee")


@app.route("/employees/toggle/<int:employee_id>", methods=["POST"])
@login_required
@admin_required
def toggle_employee(employee_id):
    db_execute("""
        UPDATE users
        SET active = NOT active
        WHERE id = %s AND role = 'employee'
    """, (employee_id,))
    flash("Employee status updated.", "success")
    return redirect(url_for("employees"))


# =========================================
# REPORTS / SETTINGS / PROFILE
# =========================================

@app.route("/reports")
@login_required
@admin_required
def reports():
    records = db_execute("""
        SELECT
            date,
            COUNT(*) FILTER (WHERE status = 'Present') AS present,
            COUNT(*) FILTER (WHERE status = 'Absent') AS absent
        FROM attendance
        GROUP BY date
        ORDER BY date DESC
        LIMIT 30
    """, fetchall=True)

    return render_template("page.html", title="Reports", records=records)


@app.route("/settings")
@login_required
@admin_required
def settings():
    return render_template("page.html", title="Settings")


@app.route("/my-profile")
@login_required
@employee_required
def my_profile():
    employee = db_execute("""
        SELECT user_id, name, mobile, department, created_at
        FROM users
        WHERE user_id = %s
    """, (session["user_id"],), fetchone=True)

    return render_template("page.html", title="My Profile", employee=employee)


# =========================================
# ERROR HANDLERS
# =========================================

@app.errorhandler(403)
def forbidden(error):
    return "Access Denied", 403


@app.errorhandler(404)
def not_found(error):
    return "Page Not Found", 404


# =========================================
# START APPLICATION
# =========================================

# Gunicorn imports this module, so initialize the database on import too.
# The initialization uses CREATE/ALTER IF NOT EXISTS and preserves existing rows.
init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
