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

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "change-this-secret-key"
)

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
# DATABASE
# =========================================

def get_db():

    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is missing")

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
# TIME
# =========================================

def current_time():

    return datetime.now(IST).replace(tzinfo=None)


def today_date():

    return current_time().date()


def current_clock():

    return current_time().time().replace(microsecond=0)


# =========================================
# DATABASE INITIALIZATION
# =========================================

def init_db():

    conn = get_db()

    try:

        cur = conn.cursor()

        # USERS

        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id SERIAL PRIMARY KEY,
                user_id VARCHAR(100) UNIQUE NOT NULL,
                employee_id VARCHAR(100),
                name VARCHAR(150) NOT NULL,
                password TEXT,
                password_hash TEXT,
                role VARCHAR(30) DEFAULT 'employee',
                mobile VARCHAR(30),
                department VARCHAR(100),
                active BOOLEAN DEFAULT TRUE,
                is_active BOOLEAN DEFAULT TRUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Existing users table compatibility

        cur.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS employee_id VARCHAR(100)
        """)

        cur.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS password TEXT
        """)

        cur.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS password_hash TEXT
        """)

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
            ADD COLUMN IF NOT EXISTS is_active BOOLEAN DEFAULT TRUE
        """)

        cur.execute("""
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        """)

        # Synchronize active flags

        cur.execute("""
            UPDATE users
            SET active = COALESCE(active, is_active, TRUE),
                is_active = COALESCE(is_active, active, TRUE)
        """)

        # ATTENDANCE

        cur.execute("""
            CREATE TABLE IF NOT EXISTS attendance (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL,
                attendance_date DATE,
                date DATE,
                check_in TIME,
                check_out TIME,
                status VARCHAR(30) DEFAULT 'Present'
            )
        """)

        cur.execute("""
            ALTER TABLE attendance
            ADD COLUMN IF NOT EXISTS attendance_date DATE
        """)

        cur.execute("""
            ALTER TABLE attendance
            ADD COLUMN IF NOT EXISTS date DATE
        """)

        cur.execute("""
            UPDATE attendance
            SET attendance_date = COALESCE(attendance_date, date),
                date = COALESCE(date, attendance_date)
            WHERE attendance_date IS NULL OR date IS NULL
        """)

        # LEAVES

        cur.execute("""
            CREATE TABLE IF NOT EXISTS leaves (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL,
                leave_type VARCHAR(100),
                start_date DATE NOT NULL,
                end_date DATE NOT NULL,
                reason TEXT,
                status VARCHAR(30) DEFAULT 'Pending',
                approved_by INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cur.execute("""
            ALTER TABLE leaves
            ADD COLUMN IF NOT EXISTS approved_by INTEGER
        """)

        # LOCATIONS

        cur.execute("""
            CREATE TABLE IF NOT EXISTS locations (
                id SERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL,
                latitude NUMERIC NOT NULL,
                longitude NUMERIC NOT NULL,
                recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # INDEXES

        cur.execute("""
            CREATE INDEX IF NOT EXISTS idx_attendance_user_date
            ON attendance(user_id, attendance_date)
        """)

        cur.execute("""
            CREATE INDEX IF NOT EXISTS idx_locations_user_time
            ON locations(user_id, recorded_at DESC)
        """)

        cur.execute("""
            CREATE INDEX IF NOT EXISTS idx_leaves_user
            ON leaves(user_id)
        """)

        # DEFAULT ADMIN

        cur.execute("""
            SELECT id
            FROM users
            WHERE user_id = %s
        """, (ADMIN_ID,))

        if not cur.fetchone():

            hashed_password = generate_password_hash(ADMIN_PASSWORD)

            cur.execute("""
                INSERT INTO users (
                    user_id,
                    employee_id,
                    name,
                    password,
                    password_hash,
                    role,
                    active,
                    is_active
                )
                VALUES (
                    %s, %s, %s, %s, %s,
                    'admin', TRUE, TRUE
                )
            """, (
                ADMIN_ID,
                ADMIN_ID,
                "Administrator",
                hashed_password,
                hashed_password
            ))

        conn.commit()

    except Exception:

        conn.rollback()
        raise

    finally:

        conn.close()


# =========================================
# USER HELPERS
# =========================================

def get_employee_db_id(user_id):

    user = db_execute("""
        SELECT id
        FROM users
        WHERE user_id = %s
    """, (user_id,), fetchone=True)

    if not user:
        return None

    return user["id"]


def get_active_user(user_id):

    return db_execute("""
        SELECT
            *,
            COALESCE(active, is_active, TRUE) AS account_active
        FROM users
        WHERE user_id = %s
    """, (user_id,), fetchone=True)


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
# LOGIN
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

        user = get_active_user(user_id)

        stored_password = None

        if user:

            stored_password = (
                user.get("password_hash")
                or user.get("password")
            )

        valid_password = False

        if stored_password:

            try:
                valid_password = check_password_hash(
                    stored_password,
                    password
                )
            except Exception:
                valid_password = False

        if (
            user
            and user["account_active"]
            and valid_password
        ):

            session.clear()
            session.permanent = True

            session["user_id"] = user["user_id"]
            session["db_id"] = user["id"]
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
        WHERE role = 'employee'
          AND COALESCE(active, is_active, TRUE) = TRUE
    """, fetchone=True)["total"]

    present_today = db_execute("""
        SELECT COUNT(DISTINCT user_id) AS total
        FROM attendance
        WHERE COALESCE(attendance_date, date) = %s
          AND status = 'Present'
    """, (today,), fetchone=True)["total"]

    absent_today = max(
        active_employees - present_today,
        0
    )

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
            ON a.user_id = u.id
           AND COALESCE(a.attendance_date, a.date) = %s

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

    uid = session["db_id"]
    today = today_date()

    present_days = db_execute("""
        SELECT COUNT(*) AS total
        FROM attendance
        WHERE user_id = %s
          AND status = 'Present'
          AND COALESCE(attendance_date, date)
              >= DATE_TRUNC('month', %s::date)::date
          AND COALESCE(attendance_date, date)
              < (DATE_TRUNC('month', %s::date) + INTERVAL '1 month')::date
    """, (uid, today, today), fetchone=True)["total"]

    absent_days = db_execute("""
        SELECT COUNT(*) AS total
        FROM attendance
        WHERE user_id = %s
          AND status = 'Absent'
          AND COALESCE(attendance_date, date)
              >= DATE_TRUNC('month', %s::date)::date
          AND COALESCE(attendance_date, date)
              < (DATE_TRUNC('month', %s::date) + INTERVAL '1 month')::date
    """, (uid, today, today), fetchone=True)["total"]

    pending_requests = db_execute("""
        SELECT COUNT(*) AS total
        FROM leaves
        WHERE user_id = %s
          AND status = 'Pending'
    """, (uid,), fetchone=True)["total"]

    today_record = db_execute("""
        SELECT *
        FROM attendance
        WHERE user_id = %s
          AND COALESCE(attendance_date, date) = %s
        ORDER BY id DESC
        LIMIT 1
    """, (uid, today), fetchone=True)

    today_status = (
        today_record["status"]
        if today_record else "Not Marked"
    )

    check_in_time = (
        today_record["check_in"].strftime("%I:%M %p")
        if today_record and today_record["check_in"]
        else "--:--"
    )

    check_out_time = (
        today_record["check_out"].strftime("%I:%M %p")
        if today_record and today_record["check_out"]
        else "--:--"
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
        ORDER BY COALESCE(attendance_date, date) DESC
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
# CHECK IN
# =========================================

@app.route("/employee/check-in", methods=["POST"])
@login_required
@employee_required
def check_in():

    uid = session["db_id"]
    today = today_date()

    existing = db_execute("""
        SELECT id
        FROM attendance
        WHERE user_id = %s
          AND COALESCE(attendance_date, date) = %s
        LIMIT 1
    """, (uid, today), fetchone=True)

    if existing:

        flash("Attendance already marked today.", "warning")

    else:

        db_execute("""
            INSERT INTO attendance (
                user_id,
                attendance_date,
                date,
                check_in,
                status
            )
            VALUES (%s, %s, %s, %s, 'Present')
        """, (
            uid,
            today,
            today,
            current_clock()
        ))

        flash("Check-in successful!", "success")

    return redirect(url_for("employee_dashboard"))


# =========================================
# CHECK OUT
# =========================================

@app.route("/employee/check-out", methods=["POST"])
@login_required
@employee_required
def check_out():

    uid = session["db_id"]
    today = today_date()

    record = db_execute("""
        SELECT *
        FROM attendance
        WHERE user_id = %s
          AND COALESCE(attendance_date, date) = %s
        ORDER BY id DESC
        LIMIT 1
    """, (uid, today), fetchone=True)

    if not record:

        flash("Please check-in first.", "warning")

    elif record["check_out"]:

        flash("Already checked out.", "warning")

    else:

        db_execute("""
            UPDATE attendance
            SET check_out = %s
            WHERE id = %s
        """, (current_clock(), record["id"]))

        flash("Check-out successful!", "success")

    return redirect(url_for("employee_dashboard"))


# =========================================
# ATTENDANCE
# =========================================

@app.route("/my-attendance")
@login_required
@employee_required
def my_attendance():

    records = db_execute("""
        SELECT *
        FROM attendance
        WHERE user_id = %s
        ORDER BY COALESCE(attendance_date, date) DESC
    """, (session["db_id"],), fetchall=True)

    return render_template(
        "page.html",
        title="My Attendance",
        records=records
    )


@app.route("/attendance")
@login_required
@admin_required
def attendance():

    records = db_execute("""
        SELECT
            a.*,
            u.name,
            u.department,
            u.user_id AS employee_id

        FROM attendance a

        LEFT JOIN users u
            ON u.id = a.user_id

        ORDER BY COALESCE(a.attendance_date, a.date) DESC

        LIMIT 200
    """, fetchall=True)

    return render_template(
        "page.html",
        title="Attendance",
        records=records
    )


# =========================================
# LEAVE APPLY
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

        if not all([
            leave_type,
            start_date,
            end_date,
            reason
        ]):

            flash("Please fill all fields.", "danger")

        elif end_date < start_date:

            flash("Invalid leave date range.", "danger")

        else:

            db_execute("""
                INSERT INTO leaves (
                    user_id,
                    leave_type,
                    start_date,
                    end_date,
                    reason,
                    status
                )
                VALUES (%s, %s, %s, %s, %s, 'Pending')
            """, (
                session["db_id"],
                leave_type,
                start_date,
                end_date,
                reason
            ))

            flash("Leave application submitted.", "success")

            return redirect(url_for("leave_history"))

    return render_template(
        "page.html",
        title="Apply Leave"
    )


# =========================================
# LEAVE HISTORY
# =========================================

@app.route("/leave-history")
@login_required
@employee_required
def leave_history():

    records = db_execute("""
        SELECT *
        FROM leaves
        WHERE user_id = %s
        ORDER BY created_at DESC
    """, (session["db_id"],), fetchall=True)

    return render_template(
        "page.html",
        title="Leave History",
        records=records
    )


# =========================================
# ADMIN LEAVE MANAGEMENT
# =========================================

@app.route("/leave-management")
@login_required
@admin_required
def leave_management():

    records = db_execute("""
        SELECT
            l.*,
            u.name,
            u.department,
            u.user_id AS employee_id

        FROM leaves l

        LEFT JOIN users u
            ON u.id = l.user_id

        ORDER BY l.created_at DESC
    """, fetchall=True)

    return render_template(
        "page.html",
        title="Leave Management",
        records=records
    )


@app.route("/leave/<int:leave_id>/<action>", methods=["POST"])
@login_required
@admin_required
def update_leave(leave_id, action):

    if action not in ["approve", "reject"]:
        abort(400)

    status = (
        "Approved"
        if action == "approve"
        else "Rejected"
    )

    db_execute("""
        UPDATE leaves
        SET status = %s,
            approved_by = %s
        WHERE id = %s
    """, (
        status,
        session["db_id"],
        leave_id
    ))

    flash("Leave " + status, "success")

    return redirect(url_for("leave_management"))


# =========================================
# EMPLOYEE LOCATION API
# =========================================

@app.route("/api/location", methods=["POST"])
@login_required
@employee_required
def save_location():

    uid = session["db_id"]

    data = request.get_json(silent=True) or {}

    latitude = data.get("latitude")
    longitude = data.get("longitude")

    if latitude is None or longitude is None:

        return jsonify(
            success=False,
            message="Location coordinates missing"
        ), 400

    try:

        latitude = float(latitude)
        longitude = float(longitude)

    except (TypeError, ValueError):

        return jsonify(
            success=False,
            message="Invalid coordinates"
        ), 400

    if not (
        -90 <= latitude <= 90
        and -180 <= longitude <= 180
    ):

        return jsonify(
            success=False,
            message="Coordinates out of range"
        ), 400

    attendance_record = db_execute("""
        SELECT check_in, check_out
        FROM attendance
        WHERE user_id = %s
          AND COALESCE(attendance_date, date) = %s
        ORDER BY id DESC
        LIMIT 1
    """, (uid, today_date()), fetchone=True)

    if (
        not attendance_record
        or not attendance_record["check_in"]
        or attendance_record["check_out"] is not None
    ):

        return jsonify(
            success=False,
            message="Location tracking is not active"
        ), 403

    db_execute("""
        INSERT INTO locations (
            user_id,
            latitude,
            longitude,
            recorded_at
        )
        VALUES (%s, %s, %s, %s)
    """, (
        uid,
        latitude,
        longitude,
        current_time()
    ))

    return jsonify(
        success=True,
        message="Location updated"
    )


# =========================================
# ADMIN LIVE LOCATION API
# =========================================

@app.route("/api/admin/live-locations")
@login_required
@admin_required
def admin_live_locations():

    today = today_date()

    rows = db_execute("""
        SELECT
            u.user_id AS employee_id,
            u.id AS db_id,
            u.name,

            latest.latitude,
            latest.longitude,
            latest.recorded_at

        FROM users u

        JOIN attendance a
            ON a.user_id = u.id
           AND COALESCE(a.attendance_date, a.date) = %s

        LEFT JOIN LATERAL (

            SELECT
                l.latitude,
                l.longitude,
                l.recorded_at

            FROM locations l

            WHERE l.user_id = u.id

            ORDER BY l.recorded_at DESC

            LIMIT 1

        ) latest ON TRUE

        WHERE u.role = 'employee'
          AND COALESCE(u.active, u.is_active, TRUE) = TRUE
          AND a.check_in IS NOT NULL
          AND a.check_out IS NULL

        ORDER BY u.name

    """, (today,), fetchall=True)

    result = []

    for row in rows:

        recorded_at = row["recorded_at"]

        result.append({

            "employee_id": row["employee_id"],
            "user_id": row["db_id"],
            "name": row["name"],

            "latitude": (
                float(row["latitude"])
                if row["latitude"] is not None
                else None
            ),

            "longitude": (
                float(row["longitude"])
                if row["longitude"] is not None
                else None
            ),

            "recorded_at": (
                recorded_at.strftime("%Y-%m-%d %H:%M:%S")
                if recorded_at else None
            ),

            "location_available": (
                row["latitude"] is not None
                and row["longitude"] is not None
            )
        })

    response = jsonify(result)

    response.headers["Cache-Control"] = (
        "no-store, no-cache, must-revalidate, max-age=0"
    )

    return response


# =========================================
# LIVE LOCATION PAGE
# =========================================

@app.route("/live-location")
@login_required
@admin_required
def live_location():

    locations = db_execute("""
        SELECT DISTINCT ON (l.user_id)

            l.user_id,
            u.user_id AS employee_id,
            u.name,
            l.latitude,
            l.longitude,
            l.recorded_at

        FROM locations l

        JOIN users u
            ON u.id = l.user_id

        JOIN attendance a
            ON a.user_id = u.id

        WHERE COALESCE(a.attendance_date, a.date) = %s
          AND a.check_in IS NOT NULL
          AND a.check_out IS NULL

        ORDER BY l.user_id, l.recorded_at DESC

    """, (today_date(),), fetchall=True)

    return render_template(
        "page.html",
        title="Live Location",
        records=locations
    )


# =========================================
# LOCATION HISTORY
# =========================================

@app.route("/location-history")
@login_required
@admin_required
def location_history():

    records = db_execute("""
        SELECT
            l.*,
            u.name,
            u.department,
            u.user_id AS employee_id

        FROM locations l

        JOIN users u
            ON u.id = l.user_id

        ORDER BY l.recorded_at DESC

        LIMIT 500
    """, fetchall=True)

    return render_template(
        "page.html",
        title="Location History",
        records=records
    )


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

    return render_template(
        "page.html",
        title="Employees",
        records=records
    )


@app.route("/employees/add", methods=["GET", "POST"])
@login_required
@admin_required
def add_employee():

    if request.method == "POST":

        employee_id = request.form.get(
            "employee_id", ""
        ).strip()

        name = request.form.get(
            "name", ""
        ).strip()

        password = request.form.get("password", "")

        mobile = request.form.get(
            "mobile", ""
        ).strip()

        department = request.form.get(
            "department", ""
        ).strip()

        if not employee_id or not name or not password:

            flash(
                "Employee ID, name and password are required.",
                "danger"
            )

        else:

            hashed_password = generate_password_hash(password)

            try:

                db_execute("""
                    INSERT INTO users (
                        user_id,
                        employee_id,
                        name,
                        password,
                        password_hash,
                        role,
                        mobile,
                        department,
                        active,
                        is_active
                    )

                    VALUES (
                        %s, %s, %s, %s, %s,
                        'employee', %s, %s, TRUE, TRUE
                    )

                """, (
                    employee_id,
                    employee_id,
                    name,
                    hashed_password,
                    hashed_password,
                    mobile,
                    department
                ))

                flash(
                    "Employee created successfully.",
                    "success"
                )

                return redirect(url_for("employees"))

            except psycopg2.errors.UniqueViolation:

                flash(
                    "Employee ID already exists.",
                    "danger"
                )

    return render_template(
        "page.html",
        title="Add Employee"
    )


@app.route("/employees/toggle/<int:employee_id>", methods=["POST"])
@login_required
@admin_required
def toggle_employee(employee_id):

    db_execute("""
        UPDATE users

        SET active = NOT COALESCE(active, TRUE),
            is_active = NOT COALESCE(active, TRUE)

        WHERE id = %s
          AND role = 'employee'

    """, (employee_id,))

    flash("Employee status updated.", "success")

    return redirect(url_for("employees"))


# =========================================
# REPORTS
# =========================================

@app.route("/reports")
@login_required
@admin_required
def reports():

    records = db_execute("""
        SELECT

            COALESCE(attendance_date, date) AS date,

            COUNT(*) FILTER (
                WHERE status = 'Present'
            ) AS present,

            COUNT(*) FILTER (
                WHERE status = 'Absent'
            ) AS absent

        FROM attendance

        GROUP BY COALESCE(attendance_date, date)

        ORDER BY COALESCE(attendance_date, date) DESC

        LIMIT 30

    """, fetchall=True)

    return render_template(
        "page.html",
        title="Reports",
        records=records
    )


# =========================================
# SETTINGS
# =========================================

@app.route("/settings")
@login_required
@admin_required
def settings():

    return render_template(
        "page.html",
        title="Settings"
    )


# =========================================
# EMPLOYEE PROFILE
# =========================================

@app.route("/my-profile")
@login_required
@employee_required
def my_profile():

    employee = db_execute("""
        SELECT
            user_id,
            name,
            mobile,
            department,
            created_at

        FROM users

        WHERE id = %s

    """, (session["db_id"],), fetchone=True)

    return render_template(
        "page.html",
        title="My Profile",
        employee=employee
    )


# =========================================
# ERROR HANDLERS
# =========================================

@app.errorhandler(403)
def forbidden(error):

    return "Access Denied", 403


@app.errorhandler(404)
def not_found(error):

    return "Page Not Found", 404


@app.errorhandler(500)
def server_error(error):

    app.logger.exception("Internal server error")

    return "Internal Server Error. Check Render logs.", 500


# =========================================
# START APPLICATION
# =========================================

init_db()


if __name__ == "__main__":

    port = int(os.environ.get("PORT", 5000))

    app.run(
        host="0.0.0.0",
        port=port,
        debug=False
    )
