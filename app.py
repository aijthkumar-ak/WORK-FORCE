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
