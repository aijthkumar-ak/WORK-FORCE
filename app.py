import os
import psycopg2
from psycopg2.extras import DictCursor
from functools import wraps
from datetime import datetime, date

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash,
    abort, jsonify, render_template_string
)

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


# =====================================
# APPLICATION CONFIGURATION
# =====================================

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY", "change-this-secret-key"
)

DATABASE_URL = os.environ.get("DATABASE_URL")

app.config["PERMANENT_SESSION_LIFETIME"] = 86400


# =====================================
# DATABASE CONNECTION
# =====================================

class DatabaseConnection:

    def __init__(self, connection):
        self.connection = connection

    def execute(self, query, params=None):

        cursor = self.connection.cursor(
            cursor_factory=DictCursor
        )

        cursor.execute(query, params or ())

        return cursor

    def commit(self):
        self.connection.commit()

    def close(self):
        self.connection.close()


def get_db():

    if not DATABASE_URL:
        raise RuntimeError(
            "DATABASE_URL environment variable is missing."
        )

    connection = psycopg2.connect(
        DATABASE_URL,
        sslmode="require"
    )

    return DatabaseConnection(connection)


# =====================================
# DATABASE INITIALIZATION
# =====================================

def init_db():

    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            user_id VARCHAR(100) UNIQUE NOT NULL,
            name VARCHAR(150) NOT NULL,
            password TEXT NOT NULL,
            role VARCHAR(20) NOT NULL,
            mobile VARCHAR(20),
            department VARCHAR(100),
            active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.execute("""
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS employee_id VARCHAR(100)
    """)

    conn.execute("""
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS password_hash TEXT
    """)

    conn.execute("""
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS user_id VARCHAR(100)
    """)

    conn.execute("""
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS password TEXT
    """)

    conn.execute("""
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS role VARCHAR(20) DEFAULT 'employee'
    """)

    conn.execute("""
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS department VARCHAR(100)
    """)

    conn.execute("""
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS active INTEGER DEFAULT 1
    """)

    conn.execute("""
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS created_at
        TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    """)

    conn.execute("""
        UPDATE users
        SET user_id = COALESCE(user_id, employee_id)
    """)

    conn.execute("""
        UPDATE users
        SET employee_id = COALESCE(employee_id, user_id)
    """)

    conn.execute("""
        UPDATE users
        SET password = COALESCE(password, password_hash)
    """)

    conn.execute("""
        UPDATE users
        SET password_hash = COALESCE(password_hash, password)
    """)

    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        users_user_id_unique_idx
        ON users(user_id)
    """)

    conn.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        users_employee_id_unique_idx
        ON users(employee_id)
    """)

    # ATTENDANCE TABLE

    conn.execute("""
        CREATE TABLE IF NOT EXISTS attendance (
            id SERIAL PRIMARY KEY,
            user_id VARCHAR(100) NOT NULL,
            date DATE NOT NULL,
            check_in VARCHAR(20),
            check_out VARCHAR(20),
            status VARCHAR(20) DEFAULT 'Present',
            UNIQUE(user_id, date),
            FOREIGN KEY(user_id)
                REFERENCES users(user_id)
        )
    """)

    # LEAVES TABLE

    conn.execute("""
        CREATE TABLE IF NOT EXISTS leaves (
            id SERIAL PRIMARY KEY,
            user_id VARCHAR(100) NOT NULL,
            leave_type VARCHAR(50),
            start_date DATE,
            end_date DATE,
            reason TEXT,
            status VARCHAR(20) DEFAULT 'Pending',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id)
                REFERENCES users(user_id)
        )
    """)

    # LOCATIONS TABLE

    conn.execute("""
        CREATE TABLE IF NOT EXISTS locations (
            id SERIAL PRIMARY KEY,
            user_id VARCHAR(100) NOT NULL,
            latitude DOUBLE PRECISION,
            longitude DOUBLE PRECISION,
            recorded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(user_id)
                REFERENCES users(user_id)
        )
    """)

    # =================================
    # ADMIN ACCOUNT CREATION / UPDATE
    # =================================

    admin_id = os.environ.get(
        "ADMIN_ID", "admin"
    )

    admin_password = os.environ.get(
        "ADMIN_PASSWORD", "Admin@123"
    )

    hashed_password = generate_password_hash(
        admin_password
    )

    existing = conn.execute("""
        SELECT id FROM users
        WHERE user_id=%s
    """, (admin_id,)).fetchone()

    if existing:

        conn.execute("""
            UPDATE users
            SET password=%s,
                password_hash=%s,
                role='admin',
                name='Administrator',
                active=1
            WHERE user_id=%s
        """, (
            hashed_password,
            hashed_password,
            admin_id
        ))

    else:

        conn.execute("""
            INSERT INTO users (
                employee_id,
                password_hash,
                user_id,
                name,
                password,
                role,
                department,
                active
            )
            VALUES (
                %s, %s, %s, %s, %s,
                'admin', 'Administration', 1
            )
        """, (
            admin_id,
            hashed_password,
            admin_id,
            "Administrator",
            hashed_password
        ))

    conn.commit()
    conn.close()


# =====================================
# AUTHENTICATION DECORATORS
# =====================================

def login_required(func):

    @wraps(func)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            return redirect(url_for("login"))

        return func(*args, **kwargs)

    return wrapper


def admin_required(func):

    @wraps(func)
    @login_required
    def wrapper(*args, **kwargs):

        if session.get("role") != "admin":
            abort(403)

        return func(*args, **kwargs)

    return wrapper


def employee_required(func):

    @wraps(func)
    @login_required
    def wrapper(*args, **kwargs):

        if session.get("role") != "employee":
            abort(403)

        return func(*args, **kwargs)

    return wrapper


# =====================================
# LOGIN PAGE
# =====================================

@app.route("/", methods=["GET"])
@app.route("/login", methods=["GET"])
def login():

    if "user_id" in session:

        if session.get("role") == "admin":
            return redirect(url_for("admin_dashboard"))

        return redirect(url_for("employee_dashboard"))

    return render_template("login.html")


# =====================================
# LOGIN AUTHENTICATION
# =====================================

@app.route("/login", methods=["POST"])
def login_post():

    user_id = request.form.get(
        "user_id", ""
    ).strip()

    password = request.form.get(
        "password", ""
    )

    if not user_id or not password:

        flash("Enter ID and Password.", "error")

        return redirect(url_for("login"))

    conn = get_db()

    try:

        user = conn.execute("""
            SELECT *
            FROM users
            WHERE user_id=%s AND active=1
        """, (user_id,)).fetchone()

    finally:

        conn.close()

    if (
        user
        and user["password_hash"]
        and check_password_hash(
            user["password_hash"], password
        )
    ):

        session.clear()

        session.permanent = True

        session["user_id"] = user["user_id"]

        session["name"] = user["name"]

        session["role"] = user["role"]

        if user["role"] == "admin":

            return redirect(
                url_for("admin_dashboard")
            )

        return redirect(
            url_for("employee_dashboard")
        )

    flash("Invalid ID or Password", "error")

    return redirect(url_for("login"))


# =====================================
# ADMIN DASHBOARD
# =====================================

@app.route("/admin/dashboard")
@admin_required
def admin_dashboard():

    conn = get_db()

    today = date.today().isoformat()

    total_employees = conn.execute("""
        SELECT COUNT(*) FROM users
        WHERE role='employee'
    """).fetchone()[0]

    active_employees = conn.execute("""
        SELECT COUNT(*) FROM users
        WHERE role='employee' AND active=1
    """).fetchone()[0]

    present_today = conn.execute("""
        SELECT COUNT(*) FROM attendance
        WHERE date=%s AND status='Present'
    """, (today,)).fetchone()[0]

    absent_today = max(
        active_employees - present_today, 0
    )

    pending_leaves = conn.execute("""
        SELECT COUNT(*) FROM leaves
        WHERE status='Pending'
    """).fetchone()[0]

    recent_employees = conn.execute("""
        SELECT
            u.user_id AS employee_id,
            u.name,
            u.department,
            a.check_in,
            COALESCE(a.status, 'Absent') AS status
        FROM users u
        LEFT JOIN attendance a
        ON u.user_id = a.user_id::text 
        AND a.date = %s
        WHERE u.role='employee'
        ORDER BY u.name
        LIMIT 10
    """, (today,)).fetchall()

    conn.close()

    return render_template(
        "admin_dashboard.html",
        total_employees=total_employees,
        active_employees=active_employees,
        present_today=present_today,
        absent_today=absent_today,
        pending_leaves=pending_leaves,
        recent_employees=recent_employees
    )


# =====================================
# EMPLOYEE DASHBOARD
# =====================================

@app.route("/employee/dashboard")
@employee_required
def employee_dashboard():

    user_id = session["user_id"]

    today = date.today()

    month_start = today.replace(
        day=1
    ).isoformat()

    if today.month == 12:

        next_month = date(
            today.year + 1, 1, 1
        )

    else:

        next_month = date(
            today.year,
            today.month + 1,
            1
        )

    next_month_start = next_month.isoformat()

    today = today.isoformat()

    conn = get_db()

    present_days = conn.execute("""
        SELECT COUNT(*) FROM attendance
        WHERE user_id=%s
        AND date >= %s AND date < %s
        AND status='Present'
    """, (
        user_id,
        month_start,
        next_month_start
    )).fetchone()[0]

    absent_days = conn.execute("""
        SELECT COUNT(*) FROM attendance
        WHERE user_id=%s
        AND date >= %s AND date < %s
        AND status='Absent'
    """, (
        user_id,
        month_start,
        next_month_start
    )).fetchone()[0]

    pending_requests = conn.execute("""
        SELECT COUNT(*) FROM leaves
        WHERE user_id=%s
        AND status='Pending'
    """, (user_id,)).fetchone()[0]

    leave_balance = 8

    today_record = conn.execute("""
        SELECT * FROM attendance
        WHERE user_id=%s AND date=%s
    """, (user_id, today)).fetchone()

    if today_record:

        today_status = today_record["status"]

        check_in_time = (
            today_record["check_in"] or "--:--"
        )

        check_out_time = (
            today_record["check_out"] or "--:--"
        )

    else:

        today_status = "Not Marked"

        check_in_time = "--:--"

        check_out_time = "--:--"

    recent_leaves = conn.execute("""
        SELECT * FROM leaves
        WHERE user_id=%s
        ORDER BY id DESC LIMIT 5
    """, (user_id,)).fetchall()

    attendance_history = conn.execute("""
        SELECT * FROM attendance
        WHERE user_id=%s
        ORDER BY date DESC LIMIT 10
    """, (user_id,)).fetchall()

    conn.close()

    return render_template(
        "employee_dashboard.html",
        employee_name=session.get("name"),
        present_days=present_days,
        absent_days=absent_days,
        leave_balance=leave_balance,
        pending_requests=pending_requests,
        today_status=today_status,
        check_in_time=check_in_time,
        check_out_time=check_out_time,
        recent_leaves=recent_leaves,
        attendance_history=attendance_history
    )


# =====================================
# ADD EMPLOYEE
# =====================================

@app.route("/employees", methods=["GET", "POST"])
@admin_required
def employees():

    conn = get_db()

    if request.method == "POST":

        user_id = request.form.get(
            "user_id", ""
        ).strip()

        name = request.form.get(
            "name", ""
        ).strip()

        password = request.form.get(
            "password", ""
        )

        mobile = request.form.get(
            "mobile", ""
        ).strip()

        department = request.form.get(
            "department", ""
        ).strip()

        if not user_id or not name or not password:

            flash(
                "Please fill all required fields.",
                "error"
            )

        else:

            try:

                hashed_password = generate_password_hash(
                    password
                )

                conn.execute("""
                    INSERT INTO users
                    (
                        employee_id,
                        password_hash,
                        user_id,
                        name,
                        password,
                        role,
                        mobile,
                        department,
                        active
                    )
                    VALUES (
                        %s, %s, %s, %s, %s,
                        'employee', %s, %s, 1
                    )
                """, (
                    user_id,
                    hashed_password,
                    user_id,
                    name,
                    hashed_password,
                    mobile,
                    department
                ))

                conn.commit()

                flash(
                    "Employee added successfully.",
                    "success"
                )

            except psycopg2.IntegrityError:

                conn.connection.rollback()

                flash(
                    "Employee ID already exists.",
                    "error"
                )

    employee_list = conn.execute("""
        SELECT user_id, name, mobile, department, active
        FROM users
        WHERE role='employee'
        ORDER BY id DESC
    """).fetchall()

    conn.close()

    return render_template_string_page(
        "Employees",
        employee_list
    )


# =====================================
# ACTIVATE / DEACTIVATE EMPLOYEE
# =====================================

@app.route(
    "/employees/toggle/<user_id>",
    methods=["POST"]
)
@admin_required
def toggle_employee(user_id):

    conn = get_db()

    conn.execute("""
        UPDATE users
        SET active = CASE
            WHEN active=1 THEN 0
            ELSE 1
        END
        WHERE user_id=%s AND role='employee'
    """, (user_id,))

    conn.commit()

    conn.close()

    flash(
        "Employee status updated.",
        "success"
    )

    return redirect(url_for("employees"))


# =====================================
# ATTENDANCE ADMIN
# =====================================

@app.route("/attendance")
@admin_required
def attendance():

    conn = get_db()

    records = conn.execute("""
        SELECT
            a.*,
            u.name
        FROM attendance a
        JOIN users u
        ON a.user_id::TEXT = u.user_id
        ORDER BY a.date DESC
        LIMIT 100
    """).fetchall()

    conn.close()

    return render_template_string_page(
        "Attendance",
        records
    )


# =====================================
# EMPLOYEE CHECK-IN
# =====================================

@app.route(
    "/employee/check-in",
    methods=["POST"]
)
@employee_required
def check_in():

    user_id = session["user_id"]

    today = date.today().isoformat()

    current_time = datetime.now().strftime(
        "%H:%M:%S"
    )

    conn = get_db()

    existing = conn.execute("""
        SELECT id FROM attendance
        WHERE user_id=%s AND date=%s
    """, (user_id, today)).fetchone()

    if existing:

        flash(
            "Attendance already marked.",
            "error"
        )

    else:

        conn.execute("""
            INSERT INTO attendance
            (user_id, date, check_in, status)
            VALUES (%s, %s, %s, 'Present')
        """, (user_id, today, current_time))

        conn.commit()

        flash(
            "Check-in successful.",
            "success"
        )

    conn.close()

    return redirect(
        url_for("employee_dashboard")
    )


# =====================================
# EMPLOYEE CHECK-OUT
# =====================================

@app.route(
    "/employee/check-out",
    methods=["POST"]
)
@employee_required
def check_out():

    user_id = session["user_id"]

    today = date.today().isoformat()

    current_time = datetime.now().strftime(
        "%H:%M:%S"
    )

    conn = get_db()

    record = conn.execute("""
        SELECT * FROM attendance
        WHERE user_id=%s AND date=%s
    """, (user_id, today)).fetchone()

    if record and not record["check_out"]:

        conn.execute("""
            UPDATE attendance
            SET check_out=%s
            WHERE user_id=%s AND date=%s
        """, (current_time, user_id, today))

        conn.commit()

        flash(
            "Check-out successful.",
            "success"
        )

    else:

        flash(
            "Please check in first.",
            "error"
        )

    conn.close()

    return redirect(
        url_for("employee_dashboard")
    )


# =====================================
# EMPLOYEE ATTENDANCE HISTORY
# =====================================

@app.route("/my-attendance")
@employee_required
def my_attendance():

    conn = get_db()

    records = conn.execute("""
        SELECT * FROM attendance
        WHERE user_id=%s
        ORDER BY date DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template_string_page(
        "My Attendance",
        records
    )


# =====================================
# APPLY LEAVE
# =====================================

@app.route(
    "/apply-leave",
    methods=["GET", "POST"]
)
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

            flash(
                "Please fill all fields.",
                "error"
            )

        elif end_date < start_date:

            flash(
                "Invalid leave dates.",
                "error"
            )

        else:

            conn = get_db()

            conn.execute("""
                INSERT INTO leaves
                (
                    user_id,
                    leave_type,
                    start_date,
                    end_date,
                    reason,
                    status
                )
                VALUES (%s, %s, %s, %s, %s, 'Pending')
            """, (
                session["user_id"],
                leave_type,
                start_date,
                end_date,
                reason
            ))

            conn.commit()

            conn.close()

            flash(
                "Leave request submitted.",
                "success"
            )

            return redirect(
                url_for("leave_history")
            )

    return render_template_string_page(
        "Apply Leave"
    )


# =====================================
# LEAVE HISTORY
# =====================================

@app.route("/leave-history")
@employee_required
def leave_history():

    conn = get_db()

    records = conn.execute("""
        SELECT * FROM leaves
        WHERE user_id=%s
        ORDER BY id DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template_string_page(
        "Leave History",
        records
    )


# =====================================
# ADMIN LEAVE MANAGEMENT
# =====================================

@app.route("/leave-management")
@admin_required
def leave_management():

    conn = get_db()

    leaves = conn.execute("""
        SELECT
            l.*,
            u.name
        FROM leaves l
        JOIN users u
        ON l.user_id=u.user_id
        ORDER BY l.id DESC
    """).fetchall()

    conn.close()

    return render_template_string_page(
        "Leave Management",
        leaves
    )


# =====================================
# APPROVE / REJECT LEAVE
# =====================================

@app.route(
    "/leave/<int:leave_id>/<action>",
    methods=["POST"]
)
@admin_required
def update_leave(leave_id, action):

    if action not in ["approve", "reject"]:
        abort(400)

    status = (
        "Approved" if action == "approve"
        else "Rejected"
    )

    conn = get_db()

    conn.execute("""
        UPDATE leaves
        SET status=%s
        WHERE id=%s
        AND status='Pending'
    """, (status, leave_id))

    conn.commit()

    conn.close()

    flash(
        "Leave status updated.",
        "success"
    )

    return redirect(
        url_for("leave_management")
    )


# =====================================
# ADMIN LIVE LOCATION
# =====================================

@app.route("/live-location")
@admin_required
def live_location():

    return render_template_string_page(
        "Live Location"
    )


# =====================================
# LOCATION UPDATE API
# =====================================

@app.route(
    "/api/location",
    methods=["POST"]
)
@employee_required
def update_location():

    data = request.get_json(silent=True) or {}

    latitude = data.get("latitude")

    longitude = data.get("longitude")

    if latitude is None or longitude is None:

        return jsonify({
            "error": "Location coordinates required"
        }), 400

    try:

        latitude = float(latitude)

        longitude = float(longitude)

        if not (
            -90 <= latitude <= 90
            and -180 <= longitude <= 180
        ):

            raise ValueError()

    except (ValueError, TypeError):

        return jsonify({
            "error": "Invalid coordinates"
        }), 400

    conn = get_db()

    conn.execute("""
        INSERT INTO locations
        (user_id, latitude, longitude)
        VALUES (%s, %s, %s)
    """, (
        session["user_id"],
        latitude,
        longitude
    ))

    conn.commit()

    conn.close()

    return jsonify({
        "message": "Location updated"
    })


# =====================================
# LOCATION HISTORY - ADMIN ONLY
# =====================================

@app.route("/location-history")
@admin_required
def location_history():

    conn = get_db()

    records = conn.execute("""
        SELECT
            l.*,
            u.name
        FROM locations l
        JOIN users u
        ON l.user_id=u.user_id
        ORDER BY l.id DESC
        LIMIT 200
    """).fetchall()

    conn.close()

    return render_template_string_page(
        "Location History",
        records
    )


# =====================================
# REPORTS
# =====================================

@app.route("/reports")
@admin_required
def reports():

    conn = get_db()

    records = conn.execute("""
        SELECT
            u.user_id,
            u.name,
            COUNT(a.id) AS attendance_days
        FROM users u
        LEFT JOIN attendance a
        ON u.user_id=a.user_id
        WHERE u.role='employee'
        GROUP BY u.user_id, u.name
        ORDER BY u.name
    """).fetchall()

    conn.close()

    return render_template_string_page(
        "Reports",
        records
    )


# =====================================
# SETTINGS
# =====================================

@app.route("/settings")
@admin_required
def settings():

    return render_template_string_page(
        "Settings"
    )


# =====================================
# EMPLOYEE PROFILE
# =====================================

@app.route("/my-profile")
@employee_required
def my_profile():

    conn = get_db()

    employee = conn.execute("""
        SELECT user_id, name, mobile, department
        FROM users
        WHERE user_id=%s
    """, (session["user_id"],)).fetchone()

    conn.close()

    return render_template_string_page(
        "My Profile",
        employee
    )


# =====================================
# SIMPLE FALLBACK PAGES
# =====================================

def render_template_string_page(
    title,
    records=None
):

    return render_template_string("""

    <!DOCTYPE html>
    <html>

    <head>

    <title>{{ title }} | WORK FORCE</title>

    <meta name="viewport"
    content="width=device-width, initial-scale=1">

    <style>

    body {
        font-family: Arial;
        background: #f3f6fa;
        padding: 30px;
        color: #172b49;
    }

    .box {
        background: white;
        padding: 25px;
        border-radius: 12px;
        max-width: 900px;
        margin: auto;
    }

    input, select, textarea {
        display: block;
        width: 100%;
        padding: 12px;
        margin: 12px 0;
        border: 1px solid #ddd;
        border-radius: 6px;
        box-sizing: border-box;
    }

    button {
        padding: 12px 20px;
        background: #173b68;
        color: white;
        border: 0;
        border-radius: 6px;
        cursor: pointer;
    }

    a {
        color: #2879dc;
        text-decoration: none;
    }

    table {
        width: 100%;
        border-collapse: collapse;
        margin-top: 20px;
    }

    td, th {
        padding: 12px;
        border-bottom: 1px solid #eee;
        text-align: left;
    }

    </style>

    </head>

    <body>

    <div class="box">

    <h2>{{ title }}</h2>

    <p>WORK FORCE Management System</p>

    <hr>

    {% if title == 'Employees' %}

    <h3>Add Employee</h3>

    <form method="POST">

        <input name="user_id"
        placeholder="Employee ID" required>

        <input name="name"
        placeholder="Employee Name" required>

        <input name="password"
        type="password"
        placeholder="Employee Password" required>

        <input name="mobile"
        placeholder="Mobile Number">

        <input name="department"
        placeholder="Department">

        <button type="submit">Add Employee</button>

    </form>

    <h3>Employee List</h3>

    <table>

    <tr>
        <th>ID</th>
        <th>Name</th>
        <th>Department</th>
        <th>Status</th>
        <th>Action</th>
    </tr>

    {% for e in records %}

    <tr>

        <td>{{ e.user_id }}</td>

        <td>{{ e.name }}</td>

        <td>{{ e.department }}</td>

        <td>
            {{ 'Active' if e.active else 'Inactive' }}
        </td>

        <td>

            <form method="POST"
            action="/employees/toggle/{{ e.user_id }}">

                <button type="submit">
                    Toggle
                </button>

            </form>

        </td>

    </tr>

    {% endfor %}

    </table>

    {% elif title == 'Apply Leave' %}

    <form method="POST">

        <select name="leave_type" required>

            <option value="">Select Leave Type</option>

            <option>Casual Leave</option>

            <option>Sick Leave</option>

            <option>Personal Leave</option>

        </select>

        <label>Start Date</label>

        <input type="date"
        name="start_date" required>

        <label>End Date</label>

        <input type="date"
        name="end_date" required>

        <textarea name="reason"
        placeholder="Leave Reason" required></textarea>

        <button type="submit">
            Submit Leave
        </button>

    </form>

    {% elif title == 'Leave Management' %}

    <table>

    <tr>
        <th>Employee</th>
        <th>Leave Type</th>
        <th>Dates</th>
        <th>Reason</th>
        <th>Status</th>
        <th>Action</th>
    </tr>

    {% for l in records %}

    <tr>

        <td>{{ l.name }}</td>

        <td>{{ l.leave_type }}</td>

        <td>{{ l.start_date }} - {{ l.end_date }}</td>

        <td>{{ l.reason }}</td>

        <td>{{ l.status }}</td>

        <td>

        {% if l.status == 'Pending' %}

        <form method="POST"
        action="/leave/{{ l.id }}/approve">

            <button>Approve</button>

        </form>

        <br>

        <form method="POST"
        action="/leave/{{ l.id }}/reject">

            <button style="background:#d9534f">
                Reject
            </button>

        </form>

        {% endif %}

        </td>

    </tr>

    {% endfor %}

    </table>

    {% elif title == 'My Profile' %}

        {% if records %}

        <p>Employee ID: {{ records.user_id }}</p>

        <p>Name: {{ records.name }}</p>

        <p>Mobile: {{ records.mobile }}</p>

        <p>Department: {{ records.department }}</p>

        {% endif %}

    {% elif title == 'Live Location' %}

        <p>Employee location records are accessible
        only to authorized administrators.</p>

        <p>Location updates require employee
        permission and consent.</p>

    {% elif title == 'Settings' %}

        <p>WORK FORCE Administration Settings</p>

    {% else %}

    <table>

    {% if records and records|length > 0 %}

        <tr>

        {% for key in records[0].keys() %}

            <th>{{ key }}</th>

        {% endfor %}

        </tr>

        {% for row in records %}

        <tr>

            {% for key in row.keys() %}

                <td>{{ row[key] }}</td>

            {% endfor %}

        </tr>

        {% endfor %}

    {% else %}

        <tr>
            <td>No records available.</td>
        </tr>

    {% endif %}

    </table>

    {% endif %}

    <br>

    <a href="/admin/dashboard">Admin Dashboard</a>

    &nbsp; | &nbsp;

    <a href="/employee/dashboard">Employee Dashboard</a>

    &nbsp; | &nbsp;

    <a href="/logout">Logout</a>

    </div>

    </body>
    </html>

    """, title=title, records=records)


# =====================================
# LOGOUT
# =====================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# =====================================
# ERROR HANDLERS
# =====================================

@app.errorhandler(403)
def forbidden(error):

    return "403 - Access Denied", 403


@app.errorhandler(404)
def not_found(error):

    return "404 - Page Not Found", 404


# =====================================
# START APPLICATION
# =====================================

init_db()


if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
