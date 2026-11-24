import os
import re
from functools import wraps
from urllib.parse import urlparse
import pymysql
from pymysql.cursors import DictCursor
from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

try:
    import cloudinary
    import cloudinary.uploader
except ImportError:
    cloudinary = None

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", "settleup-dev-secret-key")

UPLOAD_FOLDER = os.path.join("static", "uploads")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif"}
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB max upload
os.makedirs(UPLOAD_FOLDER, exist_ok=True)


def get_db_connection():
    db_url = os.getenv("DATABASE_URL") or os.getenv("MYSQL_PUBLIC_URL") or os.getenv("MYSQL_URL")
    if db_url:
        parsed = urlparse(db_url)
        return pymysql.connect(
            host=parsed.hostname,
            port=parsed.port or 3306,
            user=parsed.username,
            password=parsed.password or "",
            database=parsed.path.lstrip("/"),
            charset="utf8mb4",
            cursorclass=DictCursor,
            autocommit=False,
        )
    return pymysql.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "3306")),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv("DB_NAME", "settleup"),
        charset="utf8mb4",
        cursorclass=DictCursor,
        autocommit=False,
    )


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def save_uploaded_file(file_storage, prefix="dorm"):
    if not file_storage or not file_storage.filename or not allowed_file(file_storage.filename):
        return None
    if os.getenv("CLOUDINARY_URL") and cloudinary is not None:
        result = cloudinary.uploader.upload(file_storage, folder="settleup/dorms")
        return result.get("secure_url")
    safe_name = secure_filename(file_storage.filename)
    unique_name = f"{prefix}_{os.urandom(6).hex()}_{safe_name}"
    save_path = os.path.join(app.config["UPLOAD_FOLDER"], unique_name)
    file_storage.save(save_path)
    return f"uploads/{unique_name}"


def valid_password(password):
    return (
        len(password) >= 8
        and re.search(r"[A-Za-z]", password) is not None
        and re.search(r"\d", password) is not None
    )


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            flash("Admin access required.", "danger")
            return redirect(url_for("home"))
        return f(*args, **kwargs)
    return decorated


def can_manage_dorm(dorm):
    if "user_id" not in session:
        return False
    if session.get("role") == "admin":
        return True
    return dorm.get("user_id") == session.get("user_id")


def get_or_create_amenities(cur, amenity_string):
    if not amenity_string:
        return []
    names = []
    seen = set()
    for raw in amenity_string.split(","):
        cleaned = raw.strip()
        if cleaned and cleaned.lower() not in seen:
            seen.add(cleaned.lower())
            names.append(cleaned)

    amenity_ids = []
    for name in names:
        cur.execute("SELECT amenity_id FROM amenities WHERE LOWER(amenity_name) = LOWER(%s);", (name,))
        row = cur.fetchone()
        if row:
            amenity_ids.append(row["amenity_id"])
        else:
            cur.execute("INSERT INTO amenities (amenity_name) VALUES (%s);", (name,))
            amenity_ids.append(cur.lastrowid)
    return amenity_ids


# ---------------------------------------------------------
# AUTHENTICATION ROUTES
# ---------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password:
            flash("All fields are required.", "danger")
            return render_template("register.html")

        if not valid_password(password):
            flash("Password must be at least 8 characters and include at least 1 letter and 1 number.", "danger")
            return render_template("register.html")

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("register.html")

        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS count FROM users;")
                user_count = cur.fetchone()["count"]
                role = "admin" if user_count == 0 else "user"

                cur.execute(
                    "SELECT user_id FROM users WHERE LOWER(username) = LOWER(%s) OR LOWER(email) = LOWER(%s);",
                    (username, email),
                )
                if cur.fetchone():
                    flash("Username or email is already registered.", "danger")
                    return render_template("register.html")

                pw_hash = generate_password_hash(password)
                cur.execute(
                    """
                    INSERT INTO users (username, email, password_hash, role)
                    VALUES (%s, %s, %s, %s);
                    """,
                    (username, email, pw_hash, role),
                )
                user_id = cur.lastrowid
            conn.commit()

            session["user_id"] = user_id
            session["username"] = username
            session["role"] = role
            if role == "admin":
                flash("Account created! As the first user, you have been granted Admin privileges.", "success")
            else:
                flash("Registration successful! Welcome to SettleUP.", "success")
            return redirect(url_for("home"))
        except Exception as e:
            conn.rollback()
            flash(f"Registration error: {e}", "danger")
        finally:
            conn.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip()
        password = request.form.get("password", "")

        if not identifier or not password:
            flash("Please enter your username/email and password.", "danger")
            return render_template("login.html")

        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT user_id, username, email, password_hash, role
                    FROM users
                    WHERE LOWER(username) = LOWER(%s) OR LOWER(email) = LOWER(%s);
                    """,
                    (identifier, identifier),
                )
                user = cur.fetchone()
        finally:
            conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["user_id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            flash(f"Welcome back, {user['username']}!", "success")
            return redirect(url_for("home"))

        flash("Invalid username/email or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("home"))


# ---------------------------------------------------------
# PUBLIC LISTING & SEARCH ROUTES
# ---------------------------------------------------------
@app.route("/")
def home():
    search = request.args.get("search", "").strip()
    max_rate = request.args.get("max_rate", "").strip()
    max_fare = request.args.get("max_fare", "").strip()
    room_type = request.args.get("room_type", "").strip()
    amenity = request.args.get("amenity", "").strip()
    sort_by = request.args.get("sort_by", "newest").strip()

    conditions = []
    params = []

    if search:
        conditions.append("(LOWER(d.dorm_name) LIKE LOWER(%s) OR LOWER(d.address) LIKE LOWER(%s))")
        like_term = f"%{search}%"
        params.extend([like_term, like_term])

    if max_rate:
        try:
            rate_val = float(max_rate)
            conditions.append("""
                EXISTS (
                    SELECT 1 FROM rooms r2
                    WHERE r2.dorm_id = d.dorm_id AND r2.room_rate <= %s
                )
            """)
            params.append(rate_val)
        except ValueError:
            pass

    if max_fare:
        try:
            fare_val = float(max_fare)
            conditions.append("d.fare_to_campus IS NOT NULL AND d.fare_to_campus <= %s")
            params.append(fare_val)
        except ValueError:
            pass

    if room_type:
        conditions.append("""
            EXISTS (
                SELECT 1 FROM rooms r3
                WHERE r3.dorm_id = d.dorm_id AND LOWER(r3.room_type) = LOWER(%s)
            )
        """)
        params.append(room_type)

    if amenity:
        conditions.append("""
            EXISTS (
                SELECT 1 FROM dorm_amenities da2
                JOIN amenities a2 ON da2.amenity_id = a2.amenity_id
                WHERE da2.dorm_id = d.dorm_id AND LOWER(a2.amenity_name) = LOWER(%s)
            )
        """)
        params.append(amenity)

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""

    order_map = {
        "newest": "d.dorm_id DESC",
        "price_asc": "min_rate IS NULL, min_rate ASC",
        "price_desc": "min_rate IS NULL, min_rate DESC",
        "fare_asc": "d.fare_to_campus IS NULL, d.fare_to_campus ASC",
        "name_asc": "d.dorm_name ASC",
    }
    order_clause = order_map.get(sort_by, "d.dorm_id DESC")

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
            l.first_name AS landlord_first_name,
            l.last_name AS landlord_last_name,
            l.contact_number AS landlord_contact,
            l.email AS landlord_email,
            MIN(r.room_rate) AS min_rate,
            MAX(r.room_rate) AS max_rate,
            COUNT(DISTINCT r.room_id) AS room_count,
            (
                SELECT di.image_path
                FROM dorm_images di
                WHERE di.dorm_id = d.dorm_id
                ORDER BY di.image_id ASC
                LIMIT 1
            ) AS cover_image,
            (
                SELECT GROUP_CONCAT(DISTINCT a.amenity_name ORDER BY a.amenity_name SEPARATOR '|||')
                FROM dorm_amenities da
                JOIN amenities a ON da.amenity_id = a.amenity_id
                WHERE da.dorm_id = d.dorm_id
            ) AS amenities_str
        FROM dorms d
        JOIN landlords l ON d.landlord_id = l.landlord_id
        LEFT JOIN users u ON d.user_id = u.user_id
        LEFT JOIN rooms r ON d.dorm_id = r.dorm_id
        {where_clause}
        GROUP BY
            d.dorm_id, d.dorm_name, d.address, d.dorm_capacity, d.facebook_page,
            d.fare_to_campus, d.user_id, u.username,
            l.landlord_id, l.first_name, l.last_name, l.contact_number, l.email
        ORDER BY {order_clause};
    """

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(query, params)
            dorms = cur.fetchall()
            for dorm in dorms:
                dorm["amenities"] = dorm["amenities_str"].split("|||") if dorm.get("amenities_str") else []

            cur.execute("SELECT DISTINCT room_type FROM rooms ORDER BY room_type ASC;")
            room_types = [row["room_type"] for row in cur.fetchall()]

            cur.execute("SELECT amenity_name FROM amenities ORDER BY amenity_name ASC;")
            all_amenities = [row["amenity_name"] for row in cur.fetchall()]
    finally:
        conn.close()

    return render_template(
        "index.html",
        dorms=dorms,
        room_types=room_types,
        all_amenities=all_amenities,
        filters={
            "search": search,
            "max_rate": max_rate,
            "max_fare": max_fare,
            "room_type": room_type,
            "amenity": amenity,
            "sort_by": sort_by,
        },
    )


@app.route("/dorms/<int:dorm_id>")
def dorm_details(dorm_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    d.*,
                    u.username AS owner_username,
                    l.first_name AS landlord_first_name,
                    l.last_name AS landlord_last_name,
                    l.contact_number AS landlord_contact,
                    l.email AS landlord_email
                FROM dorms d
                JOIN landlords l ON d.landlord_id = l.landlord_id
                LEFT JOIN users u ON d.user_id = u.user_id
                WHERE d.dorm_id = %s;
                """,
                (dorm_id,),
            )
            dorm = cur.fetchone()
            if not dorm:
                flash("Dorm listing not found.", "warning")
                return redirect(url_for("home"))

            cur.execute(
                """
                SELECT a.amenity_name
                FROM dorm_amenities da
                JOIN amenities a ON da.amenity_id = a.amenity_id
                WHERE da.dorm_id = %s
                ORDER BY a.amenity_name ASC;
                """,
                (dorm_id,),
            )
            dorm_amenities = [r["amenity_name"] for r in cur.fetchall()]

            cur.execute(
                """
                SELECT
                    r.*,
                    (
                        SELECT GROUP_CONCAT(DISTINCT a.amenity_name ORDER BY a.amenity_name SEPARATOR '|||')
                        FROM room_amenities ra
                        JOIN amenities a ON ra.amenity_id = a.amenity_id
                        WHERE ra.room_id = r.room_id
                    ) AS amenities_str
                FROM rooms r
                WHERE r.dorm_id = %s
                ORDER BY r.room_rate ASC, r.room_number ASC;
                """,
                (dorm_id,),
            )
            rooms = cur.fetchall()
            for room in rooms:
                room["amenities"] = room["amenities_str"].split("|||") if room.get("amenities_str") else []

            cur.execute(
                """
                SELECT image_id, image_path, uploaded_at
                FROM dorm_images
                WHERE dorm_id = %s
                ORDER BY image_id ASC;
                """,
                (dorm_id,),
            )
            images = cur.fetchall()
    finally:
        conn.close()

    return render_template(
        "dorm_details.html",
        dorm=dorm,
        dorm_amenities=dorm_amenities,
        rooms=rooms,
        images=images,
        can_edit=can_manage_dorm(dorm),
    )


# ---------------------------------------------------------
# DORM CRUD ROUTES
# ---------------------------------------------------------
@app.route("/dorms/add", methods=["GET", "POST"])
@login_required
def add_dorm():
    if request.method == "POST":
        dorm_name = request.form.get("dorm_name", "").strip()
        address = request.form.get("address", "").strip()
        dorm_capacity = request.form.get("dorm_capacity", "").strip()
        facebook_page = request.form.get("facebook_page", "").strip()
        fare_to_campus = request.form.get("fare_to_campus", "").strip()
        amenities_raw = request.form.get("amenities", "").strip()

        first_name = request.form.get("first_name", "").strip()
        last_name = request.form.get("last_name", "").strip()
        contact_number = request.form.get("contact_number", "").strip()
        landlord_email = request.form.get("landlord_email", "").strip()

        room_number = request.form.get("room_number", "").strip()
        room_type = request.form.get("room_type", "").strip()
        room_capacity = request.form.get("room_capacity", "").strip()
        room_rate = request.form.get("room_rate", "").strip()
        room_amenities_raw = request.form.get("room_amenities", "").strip()

        if not dorm_name or not address or not first_name or not last_name or not contact_number or not landlord_email:
            flash("Please fill in all required dorm and landlord fields.", "danger")
            return render_template("add_dorm.html")

        cap_val = int(dorm_capacity) if dorm_capacity else None
        fare_val = float(fare_to_campus) if fare_to_campus else None

        conn = get_db_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO landlords (first_name, last_name, contact_number, email)
                    VALUES (%s, %s, %s, %s);
                    """,
                    (first_name, last_name, contact_number, landlord_email),
                )
                landlord_id = cur.lastrowid

                cur.execute(
                    """
                    INSERT INTO dorms (dorm_name, address, dorm_capacity, facebook_page, fare_to_campus, landlord_id, user_id)
                    VALUES (%s, %s, %s, %s, %s, %s, %s);
                    """,
                    (dorm_name, address, cap_val, facebook_page or None, fare_val, landlord_id, session["user_id"]),
                )
                dorm_id = cur.lastrowid

                for amenity_id in get_or_create_amenities(cur, amenities_raw):
                    cur.execute(
                        "INSERT IGNORE INTO dorm_amenities (dorm_id, amenity_id) VALUES (%s, %s);",
                        (dorm_id, amenity_id),
                    )

                if room_number and room_type and room_capacity and room_rate:
                    cur.execute(
                        """
                        INSERT INTO rooms (room_number, room_type, room_capacity, room_rate, dorm_id)
                        VALUES (%s, %s, %s, %s, %s);
                        """,
                        (room_number, room_type, int(room_capacity), float(room_rate), dorm_id),
                    )
                    room_id = cur.lastrowid
                    for amenity_id in get_or_create_amenities(cur, room_amenities_raw):
                        cur.execute(
                            "INSERT IGNORE INTO room_amenities (room_id, amenity_id) VALUES (%s, %s);",
                            (room_id, amenity_id),
                        )

                uploaded_files = request.files.getlist("images")
                for file in uploaded_files:
                    saved_path = save_uploaded_file(file, prefix=f"dorm_{dorm_id}")
                    if saved_path:
                        cur.execute(
                            "INSERT INTO dorm_images (dorm_id, image_path) VALUES (%s, %s);",
                            (dorm_id, saved_path),
                        )

            conn.commit()
            flash("Dorm listing created successfully!", "success")
            return redirect(url_for("dorm_details", dorm_id=dorm_id))
        except Exception as e:
            conn.rollback()
            flash(f"Error adding dorm: {e}", "danger")
        finally:
            conn.close()

    return render_template("add_dorm.html")


@app.route("/dorms/<int:dorm_id>/edit", methods=["GET", "POST"])
@login_required
def edit_dorm(dorm_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT d.*, l.first_name, l.last_name, l.contact_number, l.email AS landlord_email
                FROM dorms d
                JOIN landlords l ON d.landlord_id = l.landlord_id
                WHERE d.dorm_id = %s;
                """,
                (dorm_id,),
            )
            dorm = cur.fetchone()
            if not dorm:
                flash("Dorm not found.", "warning")
                return redirect(url_for("home"))

            if not can_manage_dorm(dorm):
                flash("You do not have permission to edit this listing.", "danger")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))

            if request.method == "POST":
                dorm_name = request.form.get("dorm_name", "").strip()
                address = request.form.get("address", "").strip()
                dorm_capacity = request.form.get("dorm_capacity", "").strip()
                facebook_page = request.form.get("facebook_page", "").strip()
                fare_to_campus = request.form.get("fare_to_campus", "").strip()
                amenities_raw = request.form.get("amenities", "").strip()

                first_name = request.form.get("first_name", "").strip()
                last_name = request.form.get("last_name", "").strip()
                contact_number = request.form.get("contact_number", "").strip()
                landlord_email = request.form.get("landlord_email", "").strip()

                cap_val = int(dorm_capacity) if dorm_capacity else None
                fare_val = float(fare_to_campus) if fare_to_campus else None

                cur.execute(
                    """
                    UPDATE landlords
                    SET first_name = %s, last_name = %s, contact_number = %s, email = %s
                    WHERE landlord_id = %s;
                    """,
                    (first_name, last_name, contact_number, landlord_email, dorm["landlord_id"]),
                )

                cur.execute(
                    """
                    UPDATE dorms
                    SET dorm_name = %s, address = %s, dorm_capacity = %s, facebook_page = %s, fare_to_campus = %s
                    WHERE dorm_id = %s;
                    """,
                    (dorm_name, address, cap_val, facebook_page or None, fare_val, dorm_id),
                )

                cur.execute("DELETE FROM dorm_amenities WHERE dorm_id = %s;", (dorm_id,))
                for amenity_id in get_or_create_amenities(cur, amenities_raw):
                    cur.execute(
                        "INSERT IGNORE INTO dorm_amenities (dorm_id, amenity_id) VALUES (%s, %s);",
                        (dorm_id, amenity_id),
                    )

                uploaded_files = request.files.getlist("images")
                for file in uploaded_files:
                    saved_path = save_uploaded_file(file, prefix=f"dorm_{dorm_id}")
                    if saved_path:
                        cur.execute(
                            "INSERT INTO dorm_images (dorm_id, image_path) VALUES (%s, %s);",
                            (dorm_id, saved_path),
                        )

                conn.commit()
                flash("Dorm listing updated!", "success")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))

            cur.execute(
                """
                SELECT a.amenity_name
                FROM dorm_amenities da
                JOIN amenities a ON da.amenity_id = a.amenity_id
                WHERE da.dorm_id = %s
                ORDER BY a.amenity_name ASC;
                """,
                (dorm_id,),
            )
            current_amenities = ", ".join(r["amenity_name"] for r in cur.fetchall())

            cur.execute("SELECT * FROM dorm_images WHERE dorm_id = %s ORDER BY image_id ASC;", (dorm_id,))
            images = cur.fetchall()
    except Exception as e:
        conn.rollback()
        flash(f"Error updating dorm: {e}", "danger")
        return redirect(url_for("dorm_details", dorm_id=dorm_id))
    finally:
        conn.close()

    return render_template("edit_dorm.html", dorm=dorm, current_amenities=current_amenities, images=images)


@app.route("/dorms/<int:dorm_id>/delete", methods=["POST"])
@login_required
def delete_dorm(dorm_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT dorm_id, user_id, landlord_id FROM dorms WHERE dorm_id = %s;", (dorm_id,))
            dorm = cur.fetchone()
            if not dorm:
                flash("Dorm not found.", "warning")
                return redirect(url_for("home"))

            if not can_manage_dorm(dorm):
                flash("You do not have permission to delete this listing.", "danger")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))

            cur.execute("SELECT image_path FROM dorm_images WHERE dorm_id = %s;", (dorm_id,))
            for img in cur.fetchall():
                if not img["image_path"].startswith("http"):
                    full_path = os.path.join("static", img["image_path"])
                    if os.path.exists(full_path):
                        os.remove(full_path)

            cur.execute("DELETE FROM dorms WHERE dorm_id = %s;", (dorm_id,))
            cur.execute("DELETE FROM landlords WHERE landlord_id = %s;", (dorm["landlord_id"],))
        conn.commit()
        flash("Dorm listing deleted.", "info")
    except Exception as e:
        conn.rollback()
        flash(f"Error deleting dorm: {e}", "danger")
    finally:
        conn.close()

    return redirect(url_for("home"))


@app.route("/images/<int:image_id>/delete", methods=["POST"])
@login_required
def delete_image(image_id):
    conn = get_db_connection()
    try:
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
                flash("Image not found.", "warning")
                return redirect(url_for("home"))

            if not can_manage_dorm(img):
                flash("Permission denied.", "danger")
                return redirect(url_for("dorm_details", dorm_id=img["dorm_id"]))

            if not img["image_path"].startswith("http"):
                full_path = os.path.join("static", img["image_path"])
                if os.path.exists(full_path):
                    os.remove(full_path)

            cur.execute("DELETE FROM dorm_images WHERE image_id = %s;", (image_id,))
        conn.commit()
        flash("Photo removed.", "info")
        return redirect(url_for("edit_dorm", dorm_id=img["dorm_id"]))
    finally:
        conn.close()


# ---------------------------------------------------------
# ROOM CRUD ROUTES
# ---------------------------------------------------------
@app.route("/dorms/<int:dorm_id>/rooms/add", methods=["GET", "POST"])
@login_required
def add_room(dorm_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM dorms WHERE dorm_id = %s;", (dorm_id,))
            dorm = cur.fetchone()
            if not dorm:
                flash("Dorm not found.", "warning")
                return redirect(url_for("home"))

            if not can_manage_dorm(dorm):
                flash("Permission denied.", "danger")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))

            if request.method == "POST":
                room_number = request.form.get("room_number", "").strip()
                room_type = request.form.get("room_type", "").strip()
                room_capacity = request.form.get("room_capacity", "").strip()
                room_rate = request.form.get("room_rate", "").strip()
                room_amenities_raw = request.form.get("room_amenities", "").strip()

                if not room_number or not room_type or not room_capacity or not room_rate:
                    flash("All room fields are required.", "danger")
                    return render_template("add_room.html", dorm=dorm)

                cur.execute(
                    """
                    INSERT INTO rooms (room_number, room_type, room_capacity, room_rate, dorm_id)
                    VALUES (%s, %s, %s, %s, %s);
                    """,
                    (room_number, room_type, int(room_capacity), float(room_rate), dorm_id),
                )
                room_id = cur.lastrowid

                for amenity_id in get_or_create_amenities(cur, room_amenities_raw):
                    cur.execute(
                        "INSERT IGNORE INTO room_amenities (room_id, amenity_id) VALUES (%s, %s);",
                        (room_id, amenity_id),
                    )

                conn.commit()
                flash("Room added successfully!", "success")
                return redirect(url_for("dorm_details", dorm_id=dorm_id))
    except Exception as e:
        conn.rollback()
        flash(f"Error adding room: {e}", "danger")
    finally:
        conn.close()

    return render_template("add_room.html", dorm=dorm)


@app.route("/rooms/<int:room_id>/edit", methods=["GET", "POST"])
@login_required
def edit_room(room_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT r.*, d.dorm_name, d.user_id
                FROM rooms r
                JOIN dorms d ON r.dorm_id = d.dorm_id
                WHERE r.room_id = %s;
                """,
                (room_id,),
            )
            room = cur.fetchone()
            if not room:
                flash("Room not found.", "warning")
                return redirect(url_for("home"))

            if not can_manage_dorm(room):
                flash("Permission denied.", "danger")
                return redirect(url_for("dorm_details", dorm_id=room["dorm_id"]))

            if request.method == "POST":
                room_number = request.form.get("room_number", "").strip()
                room_type = request.form.get("room_type", "").strip()
                room_capacity = request.form.get("room_capacity", "").strip()
                room_rate = request.form.get("room_rate", "").strip()
                room_amenities_raw = request.form.get("room_amenities", "").strip()

                cur.execute(
                    """
                    UPDATE rooms
                    SET room_number = %s, room_type = %s, room_capacity = %s, room_rate = %s
                    WHERE room_id = %s;
                    """,
                    (room_number, room_type, int(room_capacity), float(room_rate), room_id),
                )

                cur.execute("DELETE FROM room_amenities WHERE room_id = %s;", (room_id,))
                for amenity_id in get_or_create_amenities(cur, room_amenities_raw):
                    cur.execute(
                        "INSERT IGNORE INTO room_amenities (room_id, amenity_id) VALUES (%s, %s);",
                        (room_id, amenity_id),
                    )

                conn.commit()
                flash("Room updated!", "success")
                return redirect(url_for("dorm_details", dorm_id=room["dorm_id"]))

            cur.execute(
                """
                SELECT a.amenity_name
                FROM room_amenities ra
                JOIN amenities a ON ra.amenity_id = a.amenity_id
                WHERE ra.room_id = %s
                ORDER BY a.amenity_name ASC;
                """,
                (room_id,),
            )
            current_amenities = ", ".join(r["amenity_name"] for r in cur.fetchall())
    finally:
        conn.close()

    return render_template("edit_room.html", room=room, current_amenities=current_amenities)


@app.route("/rooms/<int:room_id>/delete", methods=["POST"])
@login_required
def delete_room(room_id):
    conn = get_db_connection()
    try:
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
                flash("Room not found.", "warning")
                return redirect(url_for("home"))

            if not can_manage_dorm(room):
                flash("Permission denied.", "danger")
                return redirect(url_for("dorm_details", dorm_id=room["dorm_id"]))

            cur.execute("DELETE FROM rooms WHERE room_id = %s;", (room_id,))
        conn.commit()
        flash("Room removed.", "info")
        return redirect(url_for("dorm_details", dorm_id=room["dorm_id"]))
    finally:
        conn.close()


# ---------------------------------------------------------
# ADMIN DASHBOARD ROUTES
# ---------------------------------------------------------
@app.route("/admin")
@admin_required
def admin_dashboard():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT user_id, username, email, role, created_at FROM users ORDER BY created_at ASC;")
            users = cur.fetchall()

            cur.execute(
                """
                SELECT
                    d.dorm_id,
                    d.dorm_name,
                    d.address,
                    d.fare_to_campus,
                    u.username AS owner_username,
                    l.first_name,
                    l.last_name,
                    l.contact_number,
                    COUNT(r.room_id) AS room_count
                FROM dorms d
                JOIN landlords l ON d.landlord_id = l.landlord_id
                LEFT JOIN users u ON d.user_id = u.user_id
                LEFT JOIN rooms r ON d.dorm_id = r.dorm_id
                GROUP BY
                    d.dorm_id, d.dorm_name, d.address, d.fare_to_campus,
                    u.username, l.first_name, l.last_name, l.contact_number
                ORDER BY d.dorm_id DESC;
                """
            )
            dorms = cur.fetchall()

            cur.execute("SELECT COUNT(*) AS total_rooms FROM rooms;")
            total_rooms = cur.fetchone()["total_rooms"]
    finally:
        conn.close()

    return render_template("admin.html", users=users, dorms=dorms, total_rooms=total_rooms)


@app.route("/admin/users/<int:user_id>/toggle-role", methods=["POST"])
@admin_required
def toggle_user_role(user_id):
    if user_id == session["user_id"]:
        flash("You cannot change your own admin role.", "warning")
        return redirect(url_for("admin_dashboard"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT role FROM users WHERE user_id = %s;", (user_id,))
            user = cur.fetchone()
            if user:
                new_role = "user" if user["role"] == "admin" else "admin"
                cur.execute("UPDATE users SET role = %s WHERE user_id = %s;", (new_role, user_id))
        conn.commit()
        flash("User role updated.", "success")
    finally:
        conn.close()

    return redirect(url_for("admin_dashboard"))


@app.route("/admin/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):
    if user_id == session["user_id"]:
        flash("You cannot delete your own account while logged in.", "warning")
        return redirect(url_for("admin_dashboard"))

    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM users WHERE user_id = %s;", (user_id,))
        conn.commit()
        flash("User account deleted.", "info")
    finally:
        conn.close()

    return redirect(url_for("admin_dashboard"))


# ---------------------------------------------------------
# JSON REST API ENDPOINTS
# ---------------------------------------------------------
@app.route("/api/dorms", methods=["GET"])
def api_get_dorms():
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    d.dorm_id,
                    d.dorm_name,
                    d.address,
                    d.dorm_capacity,
                    d.facebook_page,
                    CAST(d.fare_to_campus AS FLOAT) AS fare_to_campus,
                    l.first_name AS landlord_first_name,
                    l.last_name AS landlord_last_name,
                    l.contact_number AS landlord_contact,
                    l.email AS landlord_email,
                    CAST(MIN(r.room_rate) AS FLOAT) AS min_rate,
                    CAST(MAX(r.room_rate) AS FLOAT) AS max_rate,
                    COUNT(r.room_id) AS room_count
                FROM dorms d
                JOIN landlords l ON d.landlord_id = l.landlord_id
                LEFT JOIN rooms r ON d.dorm_id = r.dorm_id
                GROUP BY
                    d.dorm_id, d.dorm_name, d.address, d.dorm_capacity, d.facebook_page,
                    d.fare_to_campus, l.first_name, l.last_name, l.contact_number, l.email
                ORDER BY d.dorm_id DESC;
                """
            )
            dorms = cur.fetchall()
    finally:
        conn.close()

    return jsonify({"count": len(dorms), "dorms": dorms})


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "false").lower() == "true")