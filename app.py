import os
import uuid
from functools import wraps
from flask import (
    Flask,
    jsonify,
    request,
    render_template,
    redirect,
    url_for,
    flash,
    session,
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from dotenv import load_dotenv
import psycopg
from psycopg.rows import dict_row

load_dotenv(override=True)

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "settleup-dev-secret-key")

UPLOAD_FOLDER = os.path.join("static", "uploads", "dorms")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif"}
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def get_db_connection():
    database_url = os.getenv("DATABASE_URL")
    if database_url:
        return psycopg.connect(database_url, row_factory=dict_row)

    return psycopg.connect(
        dbname=os.getenv("DB_NAME", "settleup"),
        user=os.getenv("DB_USER", "postgres"),
        password=os.getenv("DB_PASSWORD"),
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=os.getenv("DB_PORT", "5432"),
        row_factory=dict_row,
    )


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def save_dorm_images(files, dorm_id, cur):
    for file in files:
        if file and file.filename and allowed_file(file.filename):
            safe_name = secure_filename(file.filename)
            unique_name = f"{uuid.uuid4().hex}_{safe_name}"
            full_path = os.path.join(UPLOAD_FOLDER, unique_name)
            file.save(full_path)
            rel_path = f"uploads/dorms/{unique_name}"
            cur.execute(
                "INSERT INTO dorm_images (dorm_id, image_path) VALUES (%s, %s);",
                (dorm_id, rel_path),
            )


def is_admin():
    return session.get("role") == "admin"


def can_manage_dorm(dorm):
    if not session.get("user_id"):
        return False
    if is_admin():
        return True
    return dorm.get("user_id") == session.get("user_id")


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("user_id") or not is_admin():
            flash("Administrator privileges are required to access this page.", "error")
            return redirect(url_for("home"))
        return f(*args, **kwargs)

    return decorated


# ==========================================
# AUTHENTICATION ROUTES
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]

        if not username or not email or not password:
            flash("All fields are required.", "error")
            return redirect(url_for("register"))

        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT user_id FROM users WHERE username = %s OR email = %s;",
                    (username, email),
                )
                if cur.fetchone():
                    flash("Username or email is already registered.", "error")
                    return redirect(url_for("register"))

                # First registered account automatically becomes admin
                cur.execute("SELECT COUNT(*) AS cnt FROM users;")
                role = "admin" if cur.fetchone()["cnt"] == 0 else "user"

                cur.execute(
                    """
                    INSERT INTO users (username, email, password_hash, role)
                    VALUES (%s, %s, %s, %s)
                    RETURNING user_id, username, role;
                    """,
                    (username, email, generate_password_hash(password), role),
                )
                user = cur.fetchone()
            conn.commit()

        session["user_id"] = user["user_id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        flash(f"Welcome, {user['username']}! Account role: {user['role']}.", "success")
        return redirect(url_for("home"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username_or_email = request.form["username"].strip()
        password = request.form["password"]

        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT user_id, username, password_hash, role
                    FROM users
                    WHERE username = %s OR email = %s;
                    """,
                    (username_or_email, username_or_email.lower()),
                )
                user = cur.fetchone()

        if not user or not check_password_hash(user["password_hash"], password):
            flash("Invalid username/email or password.", "error")
            return redirect(url_for("login"))

        session["user_id"] = user["user_id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        flash(f"Logged in as {user['username']}.", "success")
        return redirect(url_for("home"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("home"))


# ==========================================
# PUBLIC & USER FRONT-END ROUTES
# ==========================================

@app.route("/")
def home():
    dorm_name = request.args.get("dorm_name", "").strip()
    max_fare = request.args.get("max_fare", "").strip()
    max_rate = request.args.get("max_rate", "").strip()
    room_capacity = request.args.get("room_capacity", "").strip()
    room_type = request.args.get("room_type", "").strip()
    selected_amenities = [
        int(a) for a in request.args.getlist("amenities") if a.isdigit()
    ]

    conditions = []
    params = []

    if dorm_name:
        conditions.append("d.dorm_name ILIKE %s")
        params.append(f"%{dorm_name}%")

    if max_fare:
        try:
            conditions.append("d.fare_to_campus <= %s")
            params.append(float(max_fare))
        except ValueError:
            pass

    room_conditions = ["r2.dorm_id = d.dorm_id"]
    room_params = []

    if max_rate:
        try:
            room_conditions.append("r2.room_rate <= %s")
            room_params.append(float(max_rate))
        except ValueError:
            pass

    if room_capacity:
        try:
            room_conditions.append("r2.room_capacity = %s")
            room_params.append(int(room_capacity))
        except ValueError:
            pass

    if room_type:
        room_conditions.append("r2.room_type ILIKE %s")
        room_params.append(room_type)

    if len(room_conditions) > 1:
        conditions.append(
            f"EXISTS (SELECT 1 FROM rooms r2 WHERE {' AND '.join(room_conditions)})"
        )
        params.extend(room_params)

    for amenity_id in selected_amenities:
        conditions.append(
            """
            (
                EXISTS (
                    SELECT 1 FROM dorm_amenities da2
                    WHERE da2.dorm_id = d.dorm_id AND da2.amenity_id = %s
                )
                OR EXISTS (
                    SELECT 1 FROM rooms r3
                    JOIN room_amenities ra3 ON r3.room_id = ra3.room_id
                    WHERE r3.dorm_id = d.dorm_id AND ra3.amenity_id = %s
                )
            )
            """
        )
        params.extend([amenity_id, amenity_id])

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

    query = f"""
        SELECT
            d.dorm_id,
            d.dorm_name,
            d.address,
            d.dorm_capacity,
            d.facebook_page,
            d.fare_to_campus,
            d.user_id,
            u.username AS owner_username,
            l.first_name || ' ' || l.last_name AS landlord_name,
            l.contact_number,
            l.email,
            MIN(r.room_rate) AS min_rate,
            MAX(r.room_rate) AS max_rate,
            MIN(di.image_path) AS cover_image,
            COALESCE(
                ARRAY_AGG(DISTINCT a.amenity_name) FILTER (WHERE a.amenity_name IS NOT NULL),
                '{{}}'
            ) AS dorm_amenities
        FROM dorms d
        JOIN landlords l ON d.landlord_id = l.landlord_id
        LEFT JOIN users u ON d.user_id = u.user_id
        LEFT JOIN rooms r ON d.dorm_id = r.dorm_id
        LEFT JOIN dorm_images di ON d.dorm_id = di.dorm_id
        LEFT JOIN dorm_amenities da ON d.dorm_id = da.dorm_id
        LEFT JOIN amenities a ON da.amenity_id = a.amenity_id
        {where_clause}
        GROUP BY d.dorm_id, l.landlord_id, u.username
        ORDER BY d.dorm_id DESC;
    """

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(query, params)
            dorms = cur.fetchall()

            cur.execute("SELECT * FROM amenities ORDER BY amenity_name;")
            amenities = cur.fetchall()

            cur.execute(
                """
                SELECT DISTINCT room_type
                FROM rooms
                WHERE room_type IS NOT NULL AND TRIM(room_type) != ''
                ORDER BY room_type;
                """
            )
            room_types = [row["room_type"] for row in cur.fetchall()]

    return render_template(
        "index.html",
        dorms=dorms,
        amenities=amenities,
        room_types=room_types,
        dorm_name=dorm_name,
        max_fare=max_fare,
        max_rate=max_rate,
        room_capacity=room_capacity,
        room_type=room_type,
        selected_amenities=selected_amenities,
    )


@app.route("/dorm/<int:dorm_id>")
def dorm_details(dorm_id):
    dorm_query = """
        SELECT
            d.dorm_id,
            d.dorm_name,
            d.address,
            d.dorm_capacity,
            d.facebook_page,
            d.fare_to_campus,
            d.user_id,
            u.username AS owner_username,
            l.landlord_id,
            l.first_name || ' ' || l.last_name AS landlord_name,
            l.contact_number,
            l.email,
            COALESCE(
                ARRAY_AGG(DISTINCT a.amenity_name) FILTER (WHERE a.amenity_name IS NOT NULL),
                '{}'
            ) AS dorm_amenities
        FROM dorms d
        JOIN landlords l ON d.landlord_id = l.landlord_id
        LEFT JOIN users u ON d.user_id = u.user_id
        LEFT JOIN dorm_amenities da ON d.dorm_id = da.dorm_id
        LEFT JOIN amenities a ON da.amenity_id = a.amenity_id
        WHERE d.dorm_id = %s
        GROUP BY d.dorm_id, l.landlord_id, u.username;
    """
    rooms_query = """
        SELECT
            r.room_id,
            r.room_number,
            r.room_type,
            r.room_capacity,
            r.room_rate,
            COALESCE(
                ARRAY_AGG(DISTINCT a.amenity_name) FILTER (WHERE a.amenity_name IS NOT NULL),
                '{}'
            ) AS room_amenities
        FROM rooms r
        LEFT JOIN room_amenities ra ON r.room_id = ra.room_id
        LEFT JOIN amenities a ON ra.amenity_id = a.amenity_id
        WHERE r.dorm_id = %s
        GROUP BY r.room_id
        ORDER BY r.room_number;
    """

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(dorm_query, (dorm_id,))
            dorm = cur.fetchone()
            if not dorm:
                flash("Dorm not found.", "error")
                return redirect(url_for("home"))

            cur.execute(rooms_query, (dorm_id,))
            rooms = cur.fetchall()

            cur.execute(
                "SELECT * FROM dorm_images WHERE dorm_id = %s ORDER BY image_id;",
                (dorm_id,),
            )
            images = cur.fetchall()

    return render_template(
        "dorm_details.html",
        dorm=dorm,
        rooms=rooms,
        images=images,
        can_manage=can_manage_dorm(dorm),
    )


@app.route("/dorms/add", methods=["GET", "POST"])
@login_required
def add_dorm():
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            if request.method == "POST":
                cur.execute("SELECT COALESCE(MAX(landlord_id), 0) + 1 AS next_id FROM landlords;")
                landlord_id = cur.fetchone()["next_id"]

                cur.execute(
                    """
                    INSERT INTO landlords (landlord_id, first_name, last_name, contact_number, email)
                    VALUES (%s, %s, %s, %s, %s);
                    """,
                    (
                        landlord_id,
                        request.form["first_name"].strip(),
                        request.form["last_name"].strip(),
                        request.form["contact_number"].strip(),
                        request.form["email"].strip(),
                    ),
                )

                cur.execute("SELECT COALESCE(MAX(dorm_id), 0) + 1 AS next_id FROM dorms;")
                dorm_id = cur.fetchone()["next_id"]

                dorm_capacity = request.form.get("dorm_capacity") or None
                fare_to_campus = request.form.get("fare_to_campus") or None
                facebook_page = request.form.get("facebook_page", "").strip() or None

                cur.execute(
                    """
                    INSERT INTO dorms (
                        dorm_id, dorm_name, address, dorm_capacity,
                        facebook_page, fare_to_campus, landlord_id, user_id
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
                    """,
                    (
                        dorm_id,
                        request.form["dorm_name"].strip(),
                        request.form["address"].strip(),
                        int(dorm_capacity) if dorm_capacity else None,
                        facebook_page,
                        float(fare_to_campus) if fare_to_campus else None,
                        landlord_id,
                        session["user_id"],
                    ),
                )

                for amenity_id in request.form.getlist("amenity_ids"):
                    cur.execute(
                        "INSERT INTO dorm_amenities (dorm_id, amenity_id) VALUES (%s, %s);",
                        (dorm_id, int(amenity_id)),
                    )

                save_dorm_images(request.files.getlist("images"), dorm_id, cur)

                conn.commit()
                flash("Dorm added successfully!", "success")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))

            cur.execute("SELECT * FROM amenities ORDER BY amenity_name;")
            amenities = cur.fetchall()

    return render_template("add_dorm.html", amenities=amenities)


@app.route("/dorms/<int:dorm_id>/edit", methods=["GET", "POST"])
@login_required
def edit_dorm(dorm_id):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT d.*, l.first_name, l.last_name, l.contact_number, l.email
                FROM dorms d
                JOIN landlords l ON d.landlord_id = l.landlord_id
                WHERE d.dorm_id = %s;
                """,
                (dorm_id,),
            )
            dorm = cur.fetchone()
            if not dorm:
                flash("Dorm not found.", "error")
                return redirect(url_for("home"))

            if not can_manage_dorm(dorm):
                flash("You can only edit dorms that you uploaded.", "error")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))

            if request.method == "POST":
                cur.execute(
                    """
                    UPDATE landlords
                    SET first_name = %s, last_name = %s, contact_number = %s, email = %s
                    WHERE landlord_id = %s;
                    """,
                    (
                        request.form["first_name"].strip(),
                        request.form["last_name"].strip(),
                        request.form["contact_number"].strip(),
                        request.form["email"].strip(),
                        dorm["landlord_id"],
                    ),
                )

                dorm_capacity = request.form.get("dorm_capacity") or None
                fare_to_campus = request.form.get("fare_to_campus") or None
                facebook_page = request.form.get("facebook_page", "").strip() or None

                cur.execute(
                    """
                    UPDATE dorms
                    SET dorm_name = %s,
                        address = %s,
                        dorm_capacity = %s,
                        facebook_page = %s,
                        fare_to_campus = %s
                    WHERE dorm_id = %s;
                    """,
                    (
                        request.form["dorm_name"].strip(),
                        request.form["address"].strip(),
                        int(dorm_capacity) if dorm_capacity else None,
                        facebook_page,
                        float(fare_to_campus) if fare_to_campus else None,
                        dorm_id,
                    ),
                )

                cur.execute("DELETE FROM dorm_amenities WHERE dorm_id = %s;", (dorm_id,))
                for amenity_id in request.form.getlist("amenity_ids"):
                    cur.execute(
                        "INSERT INTO dorm_amenities (dorm_id, amenity_id) VALUES (%s, %s);",
                        (dorm_id, int(amenity_id)),
                    )

                save_dorm_images(request.files.getlist("images"), dorm_id, cur)

                conn.commit()
                flash("Dorm updated successfully!", "success")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))

            cur.execute("SELECT amenity_id FROM dorm_amenities WHERE dorm_id = %s;", (dorm_id,))
            current_amenity_ids = {row["amenity_id"] for row in cur.fetchall()}

            cur.execute("SELECT * FROM amenities ORDER BY amenity_name;")
            amenities = cur.fetchall()

            cur.execute("SELECT * FROM dorm_images WHERE dorm_id = %s ORDER BY image_id;", (dorm_id,))
            images = cur.fetchall()

    return render_template(
        "edit_dorm.html",
        dorm=dorm,
        amenities=amenities,
        current_amenity_ids=current_amenity_ids,
        images=images,
    )


@app.route("/dorms/<int:dorm_id>/images/add", methods=["POST"])
@login_required
def upload_dorm_images(dorm_id):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT dorm_id, user_id FROM dorms WHERE dorm_id = %s;", (dorm_id,))
            dorm = cur.fetchone()
            if not dorm or not can_manage_dorm(dorm):
                flash("You do not have permission to add images to this dorm.", "error")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))

            save_dorm_images(request.files.getlist("images"), dorm_id, cur)
        conn.commit()

    flash("Images uploaded!", "success")
    return redirect(url_for("dorm_details", dorm_id=dorm_id))


@app.route("/images/<int:image_id>/delete", methods=["POST"])
@login_required
def delete_dorm_image(image_id):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT di.image_id, di.image_path, di.dorm_id, d.user_id
                FROM dorm_images di
                JOIN dorms d ON di.dorm_id = d.dorm_id
                WHERE di.image_id = %s;
                """,
                (image_id,),
            )
            img = cur.fetchone()
            if not img:
                return redirect(url_for("home"))

            if not can_manage_dorm(img):
                flash("You cannot delete images from another user's dorm.", "error")
                return redirect(url_for("dorm_details", dorm_id=img["dorm_id"]))

            cur.execute("DELETE FROM dorm_images WHERE image_id = %s;", (image_id,))
        conn.commit()

    file_path = os.path.join("static", img["image_path"])
    if os.path.exists(file_path):
        os.remove(file_path)

    flash("Image removed.", "success")
    return redirect(request.referrer or url_for("dorm_details", dorm_id=img["dorm_id"]))


@app.route("/dorms/<int:dorm_id>/rooms/add", methods=["GET", "POST"])
@login_required
def add_room(dorm_id):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT dorm_id, dorm_name, user_id FROM dorms WHERE dorm_id = %s;", (dorm_id,))
            dorm = cur.fetchone()
            if not dorm:
                flash("Dorm not found.", "error")
                return redirect(url_for("home"))

            if not can_manage_dorm(dorm):
                flash("You can only add rooms to your own dorms.", "error")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))

            if request.method == "POST":
                cur.execute("SELECT COALESCE(MAX(room_id), 0) + 1 AS next_id FROM rooms;")
                room_id = cur.fetchone()["next_id"]

                cur.execute(
                    """
                    INSERT INTO rooms (room_id, room_number, room_type, room_capacity, room_rate, dorm_id)
                    VALUES (%s, %s, %s, %s, %s, %s);
                    """,
                    (
                        room_id,
                        request.form["room_number"].strip(),
                        request.form["room_type"].strip(),
                        int(request.form["room_capacity"]),
                        float(request.form["room_rate"]),
                        dorm_id,
                    ),
                )

                for amenity_id in request.form.getlist("amenity_ids"):
                    cur.execute(
                        "INSERT INTO room_amenities (room_id, amenity_id) VALUES (%s, %s);",
                        (room_id, int(amenity_id)),
                    )

                conn.commit()
                flash("Room added successfully!", "success")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))

            cur.execute("SELECT * FROM amenities ORDER BY amenity_name;")
            amenities = cur.fetchall()

    return render_template("add_room.html", dorm=dorm, amenities=amenities)


@app.route("/rooms/<int:room_id>/edit", methods=["GET", "POST"])
@login_required
def edit_room(room_id):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.*, d.user_id
                FROM rooms r
                JOIN dorms d ON r.dorm_id = d.dorm_id
                WHERE r.room_id = %s;
                """,
                (room_id,),
            )
            room = cur.fetchone()
            if not room:
                flash("Room not found.", "error")
                return redirect(url_for("home"))

            if not can_manage_dorm(room):
                flash("You can only edit rooms in your own dorms.", "error")
                return redirect(url_for("dorm_details", dorm_id=room["dorm_id"]))

            if request.method == "POST":
                cur.execute(
                    """
                    UPDATE rooms
                    SET room_number = %s,
                        room_type = %s,
                        room_capacity = %s,
                        room_rate = %s
                    WHERE room_id = %s;
                    """,
                    (
                        request.form["room_number"].strip(),
                        request.form["room_type"].strip(),
                        int(request.form["room_capacity"]),
                        float(request.form["room_rate"]),
                        room_id,
                    ),
                )

                cur.execute("DELETE FROM room_amenities WHERE room_id = %s;", (room_id,))
                for amenity_id in request.form.getlist("amenity_ids"):
                    cur.execute(
                        "INSERT INTO room_amenities (room_id, amenity_id) VALUES (%s, %s);",
                        (room_id, int(amenity_id)),
                    )

                conn.commit()
                flash("Room updated!", "success")
                return redirect(url_for("dorm_details", dorm_id=room["dorm_id"]))

            cur.execute("SELECT amenity_id FROM room_amenities WHERE room_id = %s;", (room_id,))
            current_amenity_ids = {row["amenity_id"] for row in cur.fetchall()}

            cur.execute("SELECT * FROM amenities ORDER BY amenity_name;")
            amenities = cur.fetchall()

    return render_template(
        "edit_room.html",
        room=room,
        amenities=amenities,
        current_amenity_ids=current_amenity_ids,
    )


@app.route("/rooms/<int:room_id>/delete", methods=["POST"])
@login_required
def delete_room(room_id):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.room_id, r.dorm_id, d.user_id
                FROM rooms r
                JOIN dorms d ON r.dorm_id = d.dorm_id
                WHERE r.room_id = %s;
                """,
                (room_id,),
            )
            room = cur.fetchone()
            if not room:
                return redirect(url_for("home"))

            if not can_manage_dorm(room):
                flash("You can only delete rooms in your own dorms.", "error")
                return redirect(url_for("dorm_details", dorm_id=room["dorm_id"]))

            cur.execute("DELETE FROM room_amenities WHERE room_id = %s;", (room_id,))
            cur.execute("DELETE FROM rooms WHERE room_id = %s;", (room_id,))
        conn.commit()

    flash("Room deleted.", "success")
    return redirect(request.referrer or url_for("dorm_details", dorm_id=room["dorm_id"]))


@app.route("/dorms/<int:dorm_id>/delete", methods=["POST"])
@login_required
def delete_dorm(dorm_id):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT dorm_id, landlord_id, user_id FROM dorms WHERE dorm_id = %s;", (dorm_id,))
            dorm = cur.fetchone()
            if not dorm:
                return redirect(url_for("home"))

            if not can_manage_dorm(dorm):
                flash("You can only delete dorms that you uploaded.", "error")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))

            cur.execute("SELECT image_path FROM dorm_images WHERE dorm_id = %s;", (dorm_id,))
            imgs = cur.fetchall()

            cur.execute(
                "DELETE FROM room_amenities WHERE room_id IN (SELECT room_id FROM rooms WHERE dorm_id = %s);",
                (dorm_id,),
            )
            cur.execute("DELETE FROM rooms WHERE dorm_id = %s;", (dorm_id,))
            cur.execute("DELETE FROM dorm_amenities WHERE dorm_id = %s;", (dorm_id,))
            cur.execute("DELETE FROM dorm_images WHERE dorm_id = %s;", (dorm_id,))
            cur.execute("DELETE FROM dorms WHERE dorm_id = %s;", (dorm_id,))

            # Remove landlord only if no other dorm uses that landlord_id
            cur.execute("SELECT COUNT(*) AS cnt FROM dorms WHERE landlord_id = %s;", (dorm["landlord_id"],))
            if cur.fetchone()["cnt"] == 0:
                cur.execute("DELETE FROM landlords WHERE landlord_id = %s;", (dorm["landlord_id"],))
        conn.commit()

    for img in imgs:
        file_path = os.path.join("static", img["image_path"])
        if os.path.exists(file_path):
            os.remove(file_path)

    flash("Dorm deleted.", "success")
    return redirect(request.referrer if "/admin" in (request.referrer or "") else url_for("home"))


# ==========================================
# ADMIN CONTROL PANEL (FULL TABLE ACCESS)
# ==========================================

@app.route("/admin")
@admin_required
def admin_dashboard():
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM amenities ORDER BY amenity_id;")
            amenities = cur.fetchall()

            cur.execute("SELECT * FROM dorms ORDER BY dorm_id;")
            dorms = cur.fetchall()

            cur.execute("SELECT * FROM rooms ORDER BY room_id;")
            rooms = cur.fetchall()

            cur.execute("SELECT * FROM landlords ORDER BY landlord_id;")
            landlords = cur.fetchall()

            cur.execute("SELECT user_id, username, email, role, created_at FROM users ORDER BY user_id;")
            users = cur.fetchall()

    return render_template(
        "admin.html",
        amenities=amenities,
        dorms=dorms,
        rooms=rooms,
        landlords=landlords,
        users=users,
    )


@app.route("/admin/amenities/add", methods=["POST"])
@admin_required
def admin_add_amenity():
    name = request.form["amenity_name"].strip()
    if name:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COALESCE(MAX(amenity_id), 0) + 1 AS next_id FROM amenities;")
                next_id = cur.fetchone()["next_id"]
                cur.execute(
                    "INSERT INTO amenities (amenity_id, amenity_name) VALUES (%s, %s);",
                    (next_id, name),
                )
            conn.commit()
        flash("Amenity added.", "success")
    return redirect(url_for("admin_dashboard") + "#amenities")


@app.route("/admin/amenities/<int:amenity_id>/edit", methods=["POST"])
@admin_required
def admin_edit_amenity(amenity_id):
    name = request.form["amenity_name"].strip()
    if name:
        with get_db_connection() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE amenities SET amenity_name = %s WHERE amenity_id = %s;",
                    (name, amenity_id),
                )
            conn.commit()
        flash("Amenity updated.", "success")
    return redirect(url_for("admin_dashboard") + "#amenities")


@app.route("/admin/amenities/<int:amenity_id>/delete", methods=["POST"])
@admin_required
def admin_delete_amenity(amenity_id):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM dorm_amenities WHERE amenity_id = %s;", (amenity_id,))
            cur.execute("DELETE FROM room_amenities WHERE amenity_id = %s;", (amenity_id,))
            cur.execute("DELETE FROM amenities WHERE amenity_id = %s;", (amenity_id,))
        conn.commit()
    flash("Amenity deleted.", "success")
    return redirect(url_for("admin_dashboard") + "#amenities")


@app.route("/admin/dorms/<int:dorm_id>/edit", methods=["POST"])
@admin_required
def admin_edit_dorm(dorm_id):
    dorm_capacity = request.form.get("dorm_capacity") or None
    fare_to_campus = request.form.get("fare_to_campus") or None
    facebook_page = request.form.get("facebook_page", "").strip() or None
    user_id = request.form.get("user_id") or None

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE dorms
                SET dorm_name = %s,
                    address = %s,
                    dorm_capacity = %s,
                    facebook_page = %s,
                    fare_to_campus = %s,
                    landlord_id = %s,
                    user_id = %s
                WHERE dorm_id = %s;
                """,
                (
                    request.form["dorm_name"].strip(),
                    request.form["address"].strip(),
                    int(dorm_capacity) if dorm_capacity else None,
                    facebook_page,
                    float(fare_to_campus) if fare_to_campus else None,
                    int(request.form["landlord_id"]),
                    int(user_id) if user_id else None,
                    dorm_id,
                ),
            )
        conn.commit()
    flash(f"Dorm #{dorm_id} updated.", "success")
    return redirect(url_for("admin_dashboard") + "#dorms")


@app.route("/admin/rooms/<int:room_id>/edit", methods=["POST"])
@admin_required
def admin_edit_room(room_id):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE rooms
                SET dorm_id = %s,
                    room_number = %s,
                    room_type = %s,
                    room_capacity = %s,
                    room_rate = %s
                WHERE room_id = %s;
                """,
                (
                    int(request.form["dorm_id"]),
                    request.form["room_number"].strip(),
                    request.form["room_type"].strip(),
                    int(request.form["room_capacity"]),
                    float(request.form["room_rate"]),
                    room_id,
                ),
            )
        conn.commit()
    flash(f"Room #{room_id} updated.", "success")
    return redirect(url_for("admin_dashboard") + "#rooms")


@app.route("/admin/landlords/<int:landlord_id>/edit", methods=["POST"])
@admin_required
def admin_edit_landlord(landlord_id):
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE landlords
                SET first_name = %s,
                    last_name = %s,
                    contact_number = %s,
                    email = %s
                WHERE landlord_id = %s;
                """,
                (
                    request.form["first_name"].strip(),
                    request.form["last_name"].strip(),
                    request.form["contact_number"].strip(),
                    request.form["email"].strip(),
                    landlord_id,
                ),
            )
        conn.commit()
    flash(f"Landlord #{landlord_id} updated.", "success")
    return redirect(url_for("admin_dashboard") + "#landlords")


@app.route("/admin/users/<int:user_id>/edit", methods=["POST"])
@admin_required
def admin_edit_user(user_id):
    role = request.form["role"]
    if role not in ("user", "admin"):
        role = "user"

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE users
                SET username = %s,
                    email = %s,
                    role = %s
                WHERE user_id = %s;
                """,
                (
                    request.form["username"].strip(),
                    request.form["email"].strip().lower(),
                    role,
                    user_id,
                ),
            )
        conn.commit()

    if user_id == session.get("user_id"):
        session["username"] = request.form["username"].strip()
        session["role"] = role

    flash(f"User #{user_id} updated.", "success")
    return redirect(url_for("admin_dashboard") + "#users")


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    if user_id == session.get("user_id"):
        flash("You cannot delete your own currently logged-in admin account.", "error")
        return redirect(url_for("admin_dashboard") + "#users")

    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM users WHERE user_id = %s;", (user_id,))
        conn.commit()
    flash("User deleted.", "success")
    return redirect(url_for("admin_dashboard") + "#users")


# ==========================================
# JSON API ROUTES
# ==========================================

@app.route("/api/dorms", methods=["GET"])
def api_get_dorms():
    query = """
        SELECT
            d.dorm_id,
            d.dorm_name,
            d.address,
            d.dorm_capacity,
            d.facebook_page,
            d.fare_to_campus,
            l.first_name || ' ' || l.last_name AS landlord_name,
            l.contact_number,
            l.email,
            COALESCE(
                ARRAY_AGG(DISTINCT a.amenity_name) FILTER (WHERE a.amenity_name IS NOT NULL),
                '{}'
            ) AS dorm_amenities
        FROM dorms d
        JOIN landlords l ON d.landlord_id = l.landlord_id
        LEFT JOIN dorm_amenities da ON d.dorm_id = da.dorm_id
        LEFT JOIN amenities a ON da.amenity_id = a.amenity_id
        GROUP BY d.dorm_id, l.landlord_id
        ORDER BY d.dorm_id;
    """
    with get_db_connection() as conn:
        with conn.cursor() as cur:
            cur.execute(query)
            dorms = cur.fetchall()
    return jsonify(dorms)


if __name__ == "__main__":
    debug_mode = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    port = int(os.getenv("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=debug_mode)