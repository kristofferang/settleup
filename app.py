import os
import uuid
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from werkzeug.middleware.proxy_fix import ProxyFix
import pymysql
import pymysql.cursors

_raw_cloudinary_url = os.environ.get("CLOUDINARY_URL", "").strip().strip('"').strip("'")
if _raw_cloudinary_url.startswith("CLOUDINARY_URL="):
    _raw_cloudinary_url = _raw_cloudinary_url.split("=", 1)[1].strip()

if _raw_cloudinary_url.startswith("cloudinary://"):
    os.environ["CLOUDINARY_URL"] = _raw_cloudinary_url
else:
    os.environ.pop("CLOUDINARY_URL", None)

import cloudinary
import cloudinary.uploader

# ==============================================================================
# 1. APPLICATION CONFIGURATION & PROXY SETUP
# ==============================================================================
app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "settleup-local-dev-secret-key-2026")
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
IS_VERCEL = bool(
    os.environ.get("VERCEL")
    or os.environ.get("VERCEL_ENV")
    or BASE_DIR.startswith("/var/task")
)
UPLOAD_ROOT = "/tmp/uploads" if IS_VERCEL else os.path.join(BASE_DIR, "static", "uploads")
DORM_UPLOAD_DIR = os.path.join(UPLOAD_ROOT, "dorms")
ROOM_UPLOAD_DIR = os.path.join(UPLOAD_ROOT, "rooms")
PROOF_UPLOAD_DIR = os.path.join(UPLOAD_ROOT, "proofs")

try:
    for folder in (DORM_UPLOAD_DIR, ROOM_UPLOAD_DIR, PROOF_UPLOAD_DIR):
        os.makedirs(folder, exist_ok=True)
except OSError:
    UPLOAD_ROOT = "/tmp/uploads"
    DORM_UPLOAD_DIR = os.path.join(UPLOAD_ROOT, "dorms")
    ROOM_UPLOAD_DIR = os.path.join(UPLOAD_ROOT, "rooms")
    PROOF_UPLOAD_DIR = os.path.join(UPLOAD_ROOT, "proofs")
    for folder in (DORM_UPLOAD_DIR, ROOM_UPLOAD_DIR, PROOF_UPLOAD_DIR):
        os.makedirs(folder, exist_ok=True)

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif"}

DB_CONFIG = {
    "host": os.environ.get("DB_HOST", "127.0.0.1"),
    "port": int(os.environ.get("DB_PORT", 3306)),
    "user": os.environ.get("DB_USER", "root"),
    "password": os.environ.get("DB_PASSWORD", ""),
    "database": os.environ.get("DB_NAME", "settleup"),
    "charset": "utf8mb4",
    "cursorclass": pymysql.cursors.DictCursor,
    "autocommit": False,
}
if os.environ.get("DB_HOST") and os.environ.get("DB_HOST") not in ("127.0.0.1", "localhost"):
    DB_CONFIG["ssl"] = {"ssl": {}}


# ==============================================================================
# 2. DATABASE CONNECTION & HELPERS
# ==============================================================================
def get_db():
    return pymysql.connect(**DB_CONFIG)


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def save_uploaded_file(file_storage, target_folder, subfolder_name):
    if not file_storage or file_storage.filename == "":
        return None
    if not allowed_file(file_storage.filename):
        return None

    if os.environ.get("CLOUDINARY_URL"):
        result = cloudinary.uploader.upload(
            file_storage,
            folder=f"settleup/{subfolder_name}",
            resource_type="image",
            secure=True,
        )
        return result["secure_url"]

    ext = secure_filename(file_storage.filename).rsplit(".", 1)[1].lower()
    unique_name = f"{uuid.uuid4().hex}.{ext}"
    save_path = os.path.join(target_folder, unique_name)
    file_storage.save(save_path)
    return f"uploads/{subfolder_name}/{unique_name}"


def delete_physical_file(relative_path):
    if not relative_path or relative_path.startswith("http"):
        return
    full_path = os.path.join(BASE_DIR, "static", relative_path.replace("/", os.sep))
    if os.path.exists(full_path):
        try:
            os.remove(full_path)
        except OSError:
            pass


def _parse_float(raw_value, default=0.0):
    try:
        val = float(str(raw_value).strip())
        return val if val >= 0 else default
    except (TypeError, ValueError):
        return default


def _parse_int(raw_value, default=1):
    try:
        val = int(str(raw_value).strip())
        return val if val >= 1 else default
    except (TypeError, ValueError):
        return default


def _get_or_create_category(cur, table_name, raw_category_id, new_category_name):
    if raw_category_id and str(raw_category_id).isdigit():
        return int(raw_category_id)
    cat_name = (new_category_name or "").strip() or "General"
    cur.execute(f"INSERT IGNORE INTO `{table_name}` (category_name) VALUES (%s)", (cat_name,))
    cur.execute(f"SELECT category_id FROM `{table_name}` WHERE category_name = %s", (cat_name,))
    row = cur.fetchone()
    return row["category_id"]


# ==============================================================================
# 3. AUTHENTICATION DECORATORS & TEMPLATE CONTEXT INJECTION
# ==============================================================================
def login_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapped_view


def admin_required(view_func):
    @wraps(view_func)
    def wrapped_view(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            flash("Administrator privileges are required for this page.", "danger")
            return redirect(url_for("index"))
        return view_func(*args, **kwargs)
    return wrapped_view


@app.context_processor
def inject_current_user():
    current_user = None
    if "user_id" in session:
        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT user_id, username, email, role, is_verified FROM users WHERE user_id = %s",
                    (session["user_id"],),
                )
                current_user = cur.fetchone()
                if current_user:
                    session["role"] = current_user["role"]
                    session["is_verified"] = current_user["is_verified"]
                    session["username"] = current_user["username"]
                else:
                    session.clear()
        finally:
            conn.close()
    return {"current_user": current_user}


# ==============================================================================
# 4. AUTHENTICATION ROUTES
# ==============================================================================
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("All fields are required.", "danger")
            return redirect(url_for("register"))

        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT user_id FROM users WHERE username = %s OR email = %s",
                    (username, email),
                )
                if cur.fetchone():
                    flash("Username or email is already registered.", "danger")
                    return redirect(url_for("register"))

                cur.execute("SELECT COUNT(*) AS total FROM users")
                is_first_user = cur.fetchone()["total"] == 0
                role = "admin" if is_first_user else "user"
                is_verified = 1 if is_first_user else 0

                password_hash = generate_password_hash(password)
                cur.execute(
                    """
                    INSERT INTO users (username, email, password_hash, role, is_verified)
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (username, email, password_hash, role, is_verified),
                )
                conn.commit()
                flash(
                    "Admin account created! You can now log in."
                    if is_first_user
                    else "Account created! Please log in.",
                    "success",
                )
                return redirect(url_for("login"))
        finally:
            conn.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        login_id = request.form.get("login_id", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM users WHERE username = %s OR email = %s",
                    (login_id, login_id.lower()),
                )
                user = cur.fetchone()

                if user and check_password_hash(user["password_hash"], password):
                    session["user_id"] = user["user_id"]
                    session["username"] = user["username"]
                    session["role"] = user["role"]
                    session["is_verified"] = user["is_verified"]
                    flash(f"Welcome back, {user['username']}!", "success")
                    return redirect(url_for("index"))

                flash("Invalid username/email or password.", "danger")
        finally:
            conn.close()

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))


# ==============================================================================
# 5. PUBLIC BROWSING & DYNAMIC SEARCH/FILTER ROUTES
# ==============================================================================
@app.route("/")
def index():
    search_q = request.args.get("q", "").strip()
    gender_filter = request.args.get("gender", "").strip()
    curfew_filter = request.args.get("curfew", "").strip()
    water_filter = request.args.get("water", "").strip()
    electricity_filter = request.args.get("electricity", "").strip()
    max_fare = request.args.get("max_fare", "").strip()
    min_price = request.args.get("min_price", "").strip()
    max_price = request.args.get("max_price", "").strip()
    room_type_filter = request.args.get("room_type", "").strip()
    selected_dorm_amenities = [x for x in request.args.getlist("dorm_amenity") if x.isdigit()]
    selected_room_amenities = [x for x in request.args.getlist("room_amenity") if x.isdigit()]
    sort_by = request.args.get("sort", "newest")

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT DISTINCT room_type FROM rooms ORDER BY room_type ASC")
            all_room_types = [r["room_type"] for r in cur.fetchall()]

            cur.execute(
                """
                SELECT da.*, dac.category_name
                FROM dorm_amenities da
                JOIN dorm_amenity_categories dac ON da.category_id = dac.category_id
                ORDER BY dac.category_name ASC, da.amenity_name ASC
                """
            )
            all_dorm_amenities = cur.fetchall()

            cur.execute(
                """
                SELECT ra.*, rac.category_name
                FROM room_amenities ra
                JOIN room_amenity_categories rac ON ra.category_id = rac.category_id
                ORDER BY rac.category_name ASC, ra.amenity_name ASC
                """
            )
            all_room_amenities = cur.fetchall()

            sql = """
                SELECT
                    d.*,
                    u.username AS uploader_name,
                    u.is_verified AS uploader_verified,
                    l.landlord_name,
                    COALESCE(ROUND(AVG(rev.rating), 1), 0) AS avg_rating,
                    COUNT(DISTINCT rev.review_id) AS review_count,
                    MIN(dr.monthly_rate) AS starting_rate,
                    (
                        SELECT image_path FROM dorm_images di
                        WHERE di.dorm_id = d.dorm_id
                        ORDER BY di.is_cover DESC, di.dorm_image_id ASC
                        LIMIT 1
                    ) AS cover_image
                FROM dorms d
                JOIN users u ON d.user_id = u.user_id
                JOIN landlords l ON d.landlord_id = l.landlord_id
                LEFT JOIN reviews rev ON d.dorm_id = rev.dorm_id
                LEFT JOIN dorm_rooms dr ON d.dorm_id = dr.dorm_id
                WHERE 1=1
            """
            params = []

            if search_q:
                sql += " AND (d.dorm_name LIKE %s OR d.address LIKE %s OR d.description LIKE %s)"
                like_term = f"%{search_q}%"
                params.extend([like_term, like_term, like_term])

            if gender_filter in ("All-Male", "All-Female", "Co-Ed"):
                sql += " AND d.gender_policy = %s"
                params.append(gender_filter)

            if curfew_filter == "no_curfew":
                sql += " AND (d.curfew_time IS NULL OR TRIM(d.curfew_time) = '' OR LOWER(d.curfew_time) LIKE '%%no curfew%%' OR LOWER(d.curfew_time) = 'none')"
            elif curfew_filter == "has_curfew":
                sql += " AND (d.curfew_time IS NOT NULL AND TRIM(d.curfew_time) != '' AND LOWER(d.curfew_time) NOT LIKE '%%no curfew%%' AND LOWER(d.curfew_time) != 'none')"

            if water_filter in ("Included in Rate", "Metered"):
                sql += " AND d.water_billing = %s"
                params.append(water_filter)

            if electricity_filter in ("Included in Rate", "Metered"):
                sql += " AND d.electricity_billing = %s"
                params.append(electricity_filter)

            if max_fare:
                try:
                    sql += " AND d.fare_to_campus <= %s"
                    params.append(float(max_fare))
                except ValueError:
                    pass

            if min_price:
                try:
                    sql += """
                        AND EXISTS (
                            SELECT 1 FROM dorm_rooms dr_min
                            WHERE dr_min.dorm_id = d.dorm_id AND dr_min.monthly_rate >= %s
                        )
                    """
                    params.append(float(min_price))
                except ValueError:
                    pass

            if max_price:
                try:
                    sql += """
                        AND EXISTS (
                            SELECT 1 FROM dorm_rooms dr_max
                            WHERE dr_max.dorm_id = d.dorm_id AND dr_max.monthly_rate <= %s
                        )
                    """
                    params.append(float(max_price))
                except ValueError:
                    pass

            if room_type_filter:
                sql += """
                    AND EXISTS (
                        SELECT 1 FROM dorm_rooms dr_f
                        JOIN rooms r_f ON dr_f.room_id = r_f.room_id
                        WHERE dr_f.dorm_id = d.dorm_id AND r_f.room_type = %s
                    )
                """
                params.append(room_type_filter)

            for da_id in selected_dorm_amenities:
                sql += """
                    AND EXISTS (
                        SELECT 1 FROM dorm_has_amenities dha_f
                        WHERE dha_f.dorm_id = d.dorm_id AND dha_f.dorm_amenity_id = %s
                    )
                """
                params.append(int(da_id))

            for ra_id in selected_room_amenities:
                sql += """
                    AND EXISTS (
                        SELECT 1 FROM dorm_rooms dr_ra
                        JOIN room_has_amenities rha_f ON dr_ra.dorm_room_id = rha_f.dorm_room_id
                        WHERE dr_ra.dorm_id = d.dorm_id AND rha_f.room_amenity_id = %s
                    )
                """
                params.append(int(ra_id))

            sql += " GROUP BY d.dorm_id, u.username, u.is_verified, l.landlord_name"

            if sort_by == "rating":
                sql += " ORDER BY avg_rating DESC, review_count DESC"
            elif sort_by == "fare":
                sql += " ORDER BY d.fare_to_campus ASC"
            elif sort_by == "price_low":
                sql += " ORDER BY ISNULL(starting_rate), starting_rate ASC"
            else:
                sql += " ORDER BY d.created_at DESC"

            cur.execute(sql, params)
            dorms = cur.fetchall()

            saved_ids = set()
            if "user_id" in session:
                cur.execute(
                    "SELECT dorm_id FROM saved_dorms WHERE user_id = %s",
                    (session["user_id"],),
                )
                saved_ids = {row["dorm_id"] for row in cur.fetchall()}

        return render_template(
            "index.html",
            dorms=dorms,
            saved_ids=saved_ids,
            search_q=search_q,
            gender_filter=gender_filter,
            curfew_filter=curfew_filter,
            water_filter=water_filter,
            electricity_filter=electricity_filter,
            max_fare=max_fare,
            min_price=min_price,
            max_price=max_price,
            room_type_filter=room_type_filter,
            selected_dorm_amenities=selected_dorm_amenities,
            selected_room_amenities=selected_room_amenities,
            all_room_types=all_room_types,
            all_dorm_amenities=all_dorm_amenities,
            all_room_amenities=all_room_amenities,
            sort_by=sort_by,
        )
    finally:
        conn.close()


@app.route("/dorms/<int:dorm_id>")
def dorm_detail(dorm_id):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    d.*,
                    u.username AS uploader_name,
                    u.is_verified AS uploader_verified,
                    l.landlord_name,
                    l.contact_info AS landlord_contact,
                    COALESCE(ROUND(AVG(rev.rating), 1), 0) AS avg_rating,
                    COUNT(DISTINCT rev.review_id) AS review_count
                FROM dorms d
                JOIN users u ON d.user_id = u.user_id
                JOIN landlords l ON d.landlord_id = l.landlord_id
                LEFT JOIN reviews rev ON d.dorm_id = rev.dorm_id
                WHERE d.dorm_id = %s
                GROUP BY d.dorm_id, u.username, u.is_verified, l.landlord_name, l.contact_info
                """,
                (dorm_id,),
            )
            dorm = cur.fetchone()
            if not dorm:
                abort(404)

            cur.execute(
                "SELECT * FROM dorm_images WHERE dorm_id = %s ORDER BY is_cover DESC, dorm_image_id ASC",
                (dorm_id,),
            )
            dorm_images = cur.fetchall()

            cur.execute(
                """
                SELECT da.*, dac.category_name
                FROM dorm_amenities da
                JOIN dorm_amenity_categories dac ON da.category_id = dac.category_id
                JOIN dorm_has_amenities dha ON da.dorm_amenity_id = dha.dorm_amenity_id
                WHERE dha.dorm_id = %s
                ORDER BY dac.category_name ASC, da.amenity_name ASC
                """,
                (dorm_id,),
            )
            dorm_amenities = cur.fetchall()

            cur.execute(
                """
                SELECT dr.*, r.room_type, r.room_capacity
                FROM dorm_rooms dr
                JOIN rooms r ON dr.room_id = r.room_id
                WHERE dr.dorm_id = %s
                ORDER BY dr.monthly_rate ASC
                """,
                (dorm_id,),
            )
            assigned_rooms = cur.fetchall()

            for room in assigned_rooms:
                cur.execute(
                    "SELECT * FROM room_images WHERE dorm_room_id = %s ORDER BY room_image_id ASC",
                    (room["dorm_room_id"],),
                )
                room["images"] = cur.fetchall()

                cur.execute(
                    """
                    SELECT ra.*, rac.category_name
                    FROM room_amenities ra
                    JOIN room_amenity_categories rac ON ra.category_id = rac.category_id
                    JOIN room_has_amenities rha ON ra.room_amenity_id = rha.room_amenity_id
                    WHERE rha.dorm_room_id = %s
                    ORDER BY rac.category_name ASC, ra.amenity_name ASC
                    """,
                    (room["dorm_room_id"],),
                )
                room["amenities"] = cur.fetchall()

            cur.execute(
                """
                SELECT rev.*, u.username, u.is_verified
                FROM reviews rev
                JOIN users u ON rev.user_id = u.user_id
                WHERE rev.dorm_id = %s
                ORDER BY rev.created_at DESC
                """,
                (dorm_id,),
            )
            reviews = cur.fetchall()

            is_saved = False
            user_review = None
            if "user_id" in session:
                cur.execute(
                    "SELECT 1 FROM saved_dorms WHERE user_id = %s AND dorm_id = %s",
                    (session["user_id"], dorm_id),
                )
                is_saved = bool(cur.fetchone())

                cur.execute(
                    "SELECT * FROM reviews WHERE dorm_id = %s AND user_id = %s",
                    (dorm_id, session["user_id"]),
                )
                user_review = cur.fetchone()

        return render_template(
            "dorm_detail.html",
            dorm=dorm,
            dorm_images=dorm_images,
            dorm_amenities=dorm_amenities,
            assigned_rooms=assigned_rooms,
            reviews=reviews,
            is_saved=is_saved,
            user_review=user_review,
        )
    finally:
        conn.close()


# ==============================================================================
# 6. USER DORM CRUD
# ==============================================================================
def _can_manage_dorm(cur, dorm_id):
    cur.execute("SELECT user_id FROM dorms WHERE dorm_id = %s", (dorm_id,))
    row = cur.fetchone()
    if not row:
        return None
    if session.get("role") == "admin" or row["user_id"] == session.get("user_id"):
        return True
    return False


def _sync_dorm_amenities(cur, dorm_id, selected_ids, custom_names_csv, custom_category_id):
    cur.execute("DELETE FROM dorm_has_amenities WHERE dorm_id = %s", (dorm_id,))

    amenity_ids = set()
    for raw_id in selected_ids:
        if raw_id.isdigit():
            amenity_ids.add(int(raw_id))

    if custom_names_csv:
        for name in [n.strip() for n in custom_names_csv.split(",") if n.strip()]:
            cur.execute(
                "INSERT IGNORE INTO dorm_amenities (category_id, amenity_name) VALUES (%s, %s)",
                (custom_category_id, name),
            )
            cur.execute(
                "SELECT dorm_amenity_id FROM dorm_amenities WHERE amenity_name = %s",
                (name,),
            )
            found = cur.fetchone()
            if found:
                amenity_ids.add(found["dorm_amenity_id"])

    for aid in amenity_ids:
        cur.execute(
            "INSERT IGNORE INTO dorm_has_amenities (dorm_id, dorm_amenity_id) VALUES (%s, %s)",
            (dorm_id, aid),
        )


@app.route("/dorms/add", methods=["GET", "POST"])
@login_required
def add_dorm():
    conn = get_db()
    try:
        with conn.cursor() as cur:
            if request.method == "POST":
                dorm_name = request.form.get("dorm_name", "").strip()
                address = request.form.get("address", "").strip()
                fare_to_campus = _parse_float(request.form.get("fare_to_campus", "0"))
                contact_info = request.form.get("contact_info", "").strip()
                facebook_url = request.form.get("facebook_url", "").strip() or None
                description = request.form.get("description", "").strip() or None
                gender_policy = request.form.get("gender_policy", "Co-Ed")
                if gender_policy not in ("Co-Ed", "All-Male", "All-Female"):
                    gender_policy = "Co-Ed"

                water_billing = request.form.get("water_billing", "Included in Rate")
                if water_billing not in ("Included in Rate", "Metered"):
                    water_billing = "Included in Rate"

                electricity_billing = request.form.get("electricity_billing", "Metered")
                if electricity_billing not in ("Included in Rate", "Metered"):
                    electricity_billing = "Metered"

                curfew_time = request.form.get("curfew_time", "").strip() or None
                house_rules = request.form.get("house_rules", "").strip() or None

                existing_landlord_id = request.form.get("existing_landlord_id", "").strip()
                landlord_name = request.form.get("landlord_name", "").strip()
                landlord_contact = request.form.get("landlord_contact", "").strip()

                if not dorm_name or not address or not contact_info:
                    flash("Dorm name, address, and contact info are required.", "danger")
                    return redirect(url_for("add_dorm"))

                if existing_landlord_id.isdigit():
                    landlord_id = int(existing_landlord_id)
                else:
                    if not landlord_name or not landlord_contact:
                        flash("Please select an existing landlord or enter a new landlord's name and contact.", "danger")
                        return redirect(url_for("add_dorm"))
                    cur.execute(
                        "INSERT INTO landlords (landlord_name, contact_info) VALUES (%s, %s)",
                        (landlord_name, landlord_contact),
                    )
                    landlord_id = cur.lastrowid

                cur.execute(
                    """
                    INSERT INTO dorms (
                        user_id, landlord_id, dorm_name, address, fare_to_campus,
                        contact_info, facebook_url, description, gender_policy,
                        water_billing, electricity_billing, curfew_time, house_rules
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        session["user_id"], landlord_id, dorm_name, address,
                        fare_to_campus, contact_info, facebook_url,
                        description, gender_policy, water_billing,
                        electricity_billing, curfew_time, house_rules,
                    ),
                )
                new_dorm_id = cur.lastrowid

                cat_id = _get_or_create_category(
                    cur,
                    "dorm_amenity_categories",
                    request.form.get("custom_dorm_category_id"),
                    request.form.get("new_dorm_category_name"),
                )
                _sync_dorm_amenities(
                    cur,
                    new_dorm_id,
                    request.form.getlist("dorm_amenities"),
                    request.form.get("custom_dorm_amenities", ""),
                    cat_id,
                )

                uploaded_files = request.files.getlist("dorm_images")
                cover_set = False
                for file_item in uploaded_files:
                    rel_path = save_uploaded_file(file_item, DORM_UPLOAD_DIR, "dorms")
                    if rel_path:
                        cur.execute(
                            "INSERT INTO dorm_images (dorm_id, image_path, is_cover) VALUES (%s, %s, %s)",
                            (new_dorm_id, rel_path, 1 if not cover_set else 0),
                        )
                        cover_set = True

                conn.commit()
                flash("Dorm uploaded! Now add the rooms available inside this dorm.", "success")
                return redirect(url_for("manage_dorm_rooms", dorm_id=new_dorm_id))

            cur.execute("SELECT * FROM landlords ORDER BY landlord_name ASC")
            landlords = cur.fetchall()
            cur.execute("SELECT * FROM dorm_amenity_categories ORDER BY category_name ASC")
            dorm_categories = cur.fetchall()
            cur.execute(
                """
                SELECT da.*, dac.category_name
                FROM dorm_amenities da
                JOIN dorm_amenity_categories dac ON da.category_id = dac.category_id
                ORDER BY dac.category_name ASC, da.amenity_name ASC
                """
            )
            dorm_amenities = cur.fetchall()

        return render_template(
            "dorm_form.html",
            dorm=None,
            landlords=landlords,
            dorm_categories=dorm_categories,
            dorm_amenities=dorm_amenities,
            selected_amenity_ids=set(),
        )
    finally:
        conn.close()


@app.route("/dorms/<int:dorm_id>/edit", methods=["GET", "POST"])
@login_required
def edit_dorm(dorm_id):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            permission = _can_manage_dorm(cur, dorm_id)
            if permission is None:
                abort(404)
            if not permission:
                flash("You can only edit your own dorm uploads.", "danger")
                return redirect(url_for("dorm_detail", dorm_id=dorm_id))

            if request.method == "POST":
                dorm_name = request.form.get("dorm_name", "").strip()
                address = request.form.get("address", "").strip()
                fare_to_campus = _parse_float(request.form.get("fare_to_campus", "0"))
                contact_info = request.form.get("contact_info", "").strip()
                facebook_url = request.form.get("facebook_url", "").strip() or None
                description = request.form.get("description", "").strip() or None
                gender_policy = request.form.get("gender_policy", "Co-Ed")
                if gender_policy not in ("Co-Ed", "All-Male", "All-Female"):
                    gender_policy = "Co-Ed"

                water_billing = request.form.get("water_billing", "Included in Rate")
                if water_billing not in ("Included in Rate", "Metered"):
                    water_billing = "Included in Rate"

                electricity_billing = request.form.get("electricity_billing", "Metered")
                if electricity_billing not in ("Included in Rate", "Metered"):
                    electricity_billing = "Metered"

                curfew_time = request.form.get("curfew_time", "").strip() or None
                house_rules = request.form.get("house_rules", "").strip() or None

                if not dorm_name or not address or not contact_info:
                    flash("Dorm name, address, and contact info are required.", "danger")
                    return redirect(url_for("edit_dorm", dorm_id=dorm_id))

                existing_landlord_id = request.form.get("existing_landlord_id", "").strip()
                landlord_name = request.form.get("landlord_name", "").strip()
                landlord_contact = request.form.get("landlord_contact", "").strip()

                if existing_landlord_id.isdigit():
                    landlord_id = int(existing_landlord_id)
                else:
                    if not landlord_name or not landlord_contact:
                        flash("Please select an existing landlord or enter a new landlord's name and contact.", "danger")
                        return redirect(url_for("edit_dorm", dorm_id=dorm_id))
                    cur.execute(
                        "INSERT INTO landlords (landlord_name, contact_info) VALUES (%s, %s)",
                        (landlord_name, landlord_contact),
                    )
                    landlord_id = cur.lastrowid

                cur.execute(
                    """
                    UPDATE dorms SET
                        landlord_id=%s, dorm_name=%s, address=%s, fare_to_campus=%s,
                        contact_info=%s, facebook_url=%s, description=%s, gender_policy=%s,
                        water_billing=%s, electricity_billing=%s, curfew_time=%s, house_rules=%s
                    WHERE dorm_id=%s
                    """,
                    (
                        landlord_id, dorm_name, address, fare_to_campus,
                        contact_info, facebook_url, description, gender_policy,
                        water_billing, electricity_billing, curfew_time, house_rules, dorm_id,
                    ),
                )

                cat_id = _get_or_create_category(
                    cur,
                    "dorm_amenity_categories",
                    request.form.get("custom_dorm_category_id"),
                    request.form.get("new_dorm_category_name"),
                )
                _sync_dorm_amenities(
                    cur,
                    dorm_id,
                    request.form.getlist("dorm_amenities"),
                    request.form.get("custom_dorm_amenities", ""),
                    cat_id,
                )

                for img_id in request.form.getlist("delete_image_ids"):
                    if img_id.isdigit():
                        cur.execute(
                            "SELECT image_path FROM dorm_images WHERE dorm_image_id = %s AND dorm_id = %s",
                            (int(img_id), dorm_id),
                        )
                        img_row = cur.fetchone()
                        if img_row:
                            delete_physical_file(img_row["image_path"])
                            cur.execute("DELETE FROM dorm_images WHERE dorm_image_id = %s", (int(img_id),))

                for file_item in request.files.getlist("dorm_images"):
                    rel_path = save_uploaded_file(file_item, DORM_UPLOAD_DIR, "dorms")
                    if rel_path:
                        cur.execute(
                            "INSERT INTO dorm_images (dorm_id, image_path, is_cover) VALUES (%s, %s, 0)",
                            (dorm_id, rel_path),
                        )

                cur.execute(
                    "SELECT COUNT(*) AS cnt FROM dorm_images WHERE dorm_id = %s AND is_cover = 1",
                    (dorm_id,),
                )
                if cur.fetchone()["cnt"] == 0:
                    cur.execute(
                        "SELECT dorm_image_id FROM dorm_images WHERE dorm_id = %s ORDER BY dorm_image_id ASC LIMIT 1",
                        (dorm_id,),
                    )
                    first_img = cur.fetchone()
                    if first_img:
                        cur.execute(
                            "UPDATE dorm_images SET is_cover = 1 WHERE dorm_image_id = %s",
                            (first_img["dorm_image_id"],),
                        )

                conn.commit()
                flash("Dorm updated successfully!", "success")
                return redirect(url_for("dorm_detail", dorm_id=dorm_id))

            cur.execute("SELECT * FROM dorms WHERE dorm_id = %s", (dorm_id,))
            dorm = cur.fetchone()
            cur.execute("SELECT * FROM landlords ORDER BY landlord_name ASC")
            landlords = cur.fetchall()
            cur.execute("SELECT * FROM dorm_amenity_categories ORDER BY category_name ASC")
            dorm_categories = cur.fetchall()
            cur.execute(
                """
                SELECT da.*, dac.category_name
                FROM dorm_amenities da
                JOIN dorm_amenity_categories dac ON da.category_id = dac.category_id
                ORDER BY dac.category_name ASC, da.amenity_name ASC
                """
            )
            dorm_amenities = cur.fetchall()
            cur.execute("SELECT dorm_amenity_id FROM dorm_has_amenities WHERE dorm_id = %s", (dorm_id,))
            selected_amenity_ids = {row["dorm_amenity_id"] for row in cur.fetchall()}
            cur.execute("SELECT * FROM dorm_images WHERE dorm_id = %s", (dorm_id,))
            dorm_images = cur.fetchall()

        return render_template(
            "dorm_form.html",
            dorm=dorm,
            landlords=landlords,
            dorm_categories=dorm_categories,
            dorm_amenities=dorm_amenities,
            selected_amenity_ids=selected_amenity_ids,
            dorm_images=dorm_images,
        )
    finally:
        conn.close()


@app.route("/dorms/<int:dorm_id>/delete", methods=["POST"])
@login_required
def delete_dorm(dorm_id):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            permission = _can_manage_dorm(cur, dorm_id)
            if permission is None:
                abort(404)
            if not permission:
                flash("You do not have permission to delete this dorm.", "danger")
                return redirect(url_for("dorm_detail", dorm_id=dorm_id))

            cur.execute("SELECT image_path FROM dorm_images WHERE dorm_id = %s", (dorm_id,))
            for img in cur.fetchall():
                delete_physical_file(img["image_path"])

            cur.execute(
                """
                SELECT ri.image_path FROM room_images ri
                JOIN dorm_rooms dr ON ri.dorm_room_id = dr.dorm_room_id
                WHERE dr.dorm_id = %s
                """,
                (dorm_id,),
            )
            for r_img in cur.fetchall():
                delete_physical_file(r_img["image_path"])

            cur.execute("DELETE FROM dorms WHERE dorm_id = %s", (dorm_id,))
            conn.commit()
            flash("Dorm and all its rooms/images were deleted.", "info")
            return redirect(url_for("index"))
    finally:
        conn.close()


# ==============================================================================
# 7. ROOM ASSIGNMENT CRUD
# ==============================================================================
def _sync_room_amenities(cur, dorm_room_id, selected_ids, custom_names_csv, custom_category_id):
    cur.execute("DELETE FROM room_has_amenities WHERE dorm_room_id = %s", (dorm_room_id,))

    amenity_ids = set()
    for raw_id in selected_ids:
        if raw_id.isdigit():
            amenity_ids.add(int(raw_id))

    if custom_names_csv:
        for name in [n.strip() for n in custom_names_csv.split(",") if n.strip()]:
            cur.execute(
                "INSERT IGNORE INTO room_amenities (category_id, amenity_name) VALUES (%s, %s)",
                (custom_category_id, name),
            )
            cur.execute(
                "SELECT room_amenity_id FROM room_amenities WHERE amenity_name = %s",
                (name,),
            )
            found = cur.fetchone()
            if found:
                amenity_ids.add(found["room_amenity_id"])

    for aid in amenity_ids:
        cur.execute(
            "INSERT IGNORE INTO room_has_amenities (dorm_room_id, room_amenity_id) VALUES (%s, %s)",
            (dorm_room_id, aid),
        )


@app.route("/dorms/<int:dorm_id>/rooms", methods=["GET", "POST"])
@login_required
def manage_dorm_rooms(dorm_id):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            permission = _can_manage_dorm(cur, dorm_id)
            if permission is None:
                abort(404)
            if not permission:
                flash("You can only manage rooms for your own dorms.", "danger")
                return redirect(url_for("dorm_detail", dorm_id=dorm_id))

            if request.method == "POST":
                existing_room_id = request.form.get("existing_room_id", "").strip()
                room_type = request.form.get("room_type", "").strip()
                room_capacity = _parse_int(request.form.get("room_capacity", "1"), 1)

                monthly_rate = _parse_float(request.form.get("monthly_rate", "0"))
                advance_payment = _parse_float(request.form.get("advance_payment", "0"))
                security_deposit = _parse_float(request.form.get("security_deposit", "0"))
                utilities_note = request.form.get("utilities_note", "").strip() or None

                if existing_room_id.isdigit():
                    room_id = int(existing_room_id)
                else:
                    if not room_type:
                        flash("Please select an existing room type or enter a new room type name.", "danger")
                        return redirect(url_for("manage_dorm_rooms", dorm_id=dorm_id))
                    cur.execute(
                        "INSERT INTO rooms (room_type, room_capacity) VALUES (%s, %s)",
                        (room_type, room_capacity),
                    )
                    room_id = cur.lastrowid

                cur.execute(
                    """
                    INSERT INTO dorm_rooms (
                        dorm_id, room_id, monthly_rate, advance_payment, security_deposit, utilities_note
                    ) VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        dorm_id, room_id, monthly_rate,
                        advance_payment, security_deposit, utilities_note,
                    ),
                )
                new_dorm_room_id = cur.lastrowid

                cat_id = _get_or_create_category(
                    cur,
                    "room_amenity_categories",
                    request.form.get("custom_room_category_id"),
                    request.form.get("new_room_category_name"),
                )
                _sync_room_amenities(
                    cur,
                    new_dorm_room_id,
                    request.form.getlist("room_amenities"),
                    request.form.get("custom_room_amenities", ""),
                    cat_id,
                )

                for file_item in request.files.getlist("room_images"):
                    rel_path = save_uploaded_file(file_item, ROOM_UPLOAD_DIR, "rooms")
                    if rel_path:
                        cur.execute(
                            "INSERT INTO room_images (dorm_room_id, image_path) VALUES (%s, %s)",
                            (new_dorm_room_id, rel_path),
                        )

                conn.commit()
                flash("Room added to dorm!", "success")
                return redirect(url_for("manage_dorm_rooms", dorm_id=dorm_id))

            cur.execute("SELECT * FROM dorms WHERE dorm_id = %s", (dorm_id,))
            dorm = cur.fetchone()

            cur.execute(
                """
                SELECT dr.*, r.room_type, r.room_capacity
                FROM dorm_rooms dr
                JOIN rooms r ON dr.room_id = r.room_id
                WHERE dr.dorm_id = %s
                ORDER BY dr.dorm_room_id DESC
                """,
                (dorm_id,),
            )
            assigned_rooms = cur.fetchall()
            for r in assigned_rooms:
                cur.execute("SELECT * FROM room_images WHERE dorm_room_id = %s", (r["dorm_room_id"],))
                r["images"] = cur.fetchall()

            cur.execute("SELECT * FROM rooms ORDER BY room_type ASC, room_capacity ASC")
            room_catalog = cur.fetchall()

            cur.execute("SELECT * FROM room_amenity_categories ORDER BY category_name ASC")
            room_categories = cur.fetchall()

            cur.execute(
                """
                SELECT ra.*, rac.category_name
                FROM room_amenities ra
                JOIN room_amenity_categories rac ON ra.category_id = rac.category_id
                ORDER BY rac.category_name ASC, ra.amenity_name ASC
                """
            )
            room_amenities = cur.fetchall()

        return render_template(
            "manage_rooms.html",
            dorm=dorm,
            assigned_rooms=assigned_rooms,
            room_catalog=room_catalog,
            room_categories=room_categories,
            room_amenities=room_amenities,
        )
    finally:
        conn.close()


@app.route("/dorm-rooms/<int:dorm_room_id>/edit", methods=["GET", "POST"])
@login_required
def edit_dorm_room(dorm_room_id):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT dr.*, r.room_type, r.room_capacity, d.dorm_name
                FROM dorm_rooms dr
                JOIN rooms r ON dr.room_id = r.room_id
                JOIN dorms d ON dr.dorm_id = d.dorm_id
                WHERE dr.dorm_room_id = %s
                """,
                (dorm_room_id,),
            )
            dorm_room = cur.fetchone()
            if not dorm_room:
                abort(404)

            if not _can_manage_dorm(cur, dorm_room["dorm_id"]):
                flash("Permission denied.", "danger")
                return redirect(url_for("dorm_detail", dorm_id=dorm_room["dorm_id"]))

            if request.method == "POST":
                monthly_rate = _parse_float(request.form.get("monthly_rate", "0"))
                advance_payment = _parse_float(request.form.get("advance_payment", "0"))
                security_deposit = _parse_float(request.form.get("security_deposit", "0"))
                utilities_note = request.form.get("utilities_note", "").strip() or None

                cur.execute(
                    """
                    UPDATE dorm_rooms
                    SET monthly_rate=%s, advance_payment=%s, security_deposit=%s, utilities_note=%s
                    WHERE dorm_room_id=%s
                    """,
                    (monthly_rate, advance_payment, security_deposit, utilities_note, dorm_room_id),
                )

                cat_id = _get_or_create_category(
                    cur,
                    "room_amenity_categories",
                    request.form.get("custom_room_category_id"),
                    request.form.get("new_room_category_name"),
                )
                _sync_room_amenities(
                    cur,
                    dorm_room_id,
                    request.form.getlist("room_amenities"),
                    request.form.get("custom_room_amenities", ""),
                    cat_id,
                )

                for img_id in request.form.getlist("delete_room_image_ids"):
                    if img_id.isdigit():
                        cur.execute(
                            "SELECT image_path FROM room_images WHERE room_image_id = %s AND dorm_room_id = %s",
                            (int(img_id), dorm_room_id),
                        )
                        img_row = cur.fetchone()
                        if img_row:
                            delete_physical_file(img_row["image_path"])
                            cur.execute("DELETE FROM room_images WHERE room_image_id = %s", (int(img_id),))

                for file_item in request.files.getlist("room_images"):
                    rel_path = save_uploaded_file(file_item, ROOM_UPLOAD_DIR, "rooms")
                    if rel_path:
                        cur.execute(
                            "INSERT INTO room_images (dorm_room_id, image_path) VALUES (%s, %s)",
                            (dorm_room_id, rel_path),
                        )

                conn.commit()
                flash("Room details updated!", "success")
                return redirect(url_for("manage_dorm_rooms", dorm_id=dorm_room["dorm_id"]))

            cur.execute("SELECT * FROM room_amenity_categories ORDER BY category_name ASC")
            room_categories = cur.fetchall()
            cur.execute(
                """
                SELECT ra.*, rac.category_name
                FROM room_amenities ra
                JOIN room_amenity_categories rac ON ra.category_id = rac.category_id
                ORDER BY rac.category_name ASC, ra.amenity_name ASC
                """
            )
            room_amenities = cur.fetchall()
            cur.execute("SELECT room_amenity_id FROM room_has_amenities WHERE dorm_room_id = %s", (dorm_room_id,))
            selected_room_amenity_ids = {row["room_amenity_id"] for row in cur.fetchall()}
            cur.execute("SELECT * FROM room_images WHERE dorm_room_id = %s", (dorm_room_id,))
            room_images = cur.fetchall()

        return render_template(
            "edit_room.html",
            dorm_room=dorm_room,
            room_categories=room_categories,
            room_amenities=room_amenities,
            selected_room_amenity_ids=selected_room_amenity_ids,
            room_images=room_images,
        )
    finally:
        conn.close()


@app.route("/dorm-rooms/<int:dorm_room_id>/delete", methods=["POST"])
@login_required
def delete_dorm_room(dorm_room_id):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT dorm_id FROM dorm_rooms WHERE dorm_room_id = %s", (dorm_room_id,))
            row = cur.fetchone()
            if not row:
                abort(404)
            dorm_id = row["dorm_id"]

            if not _can_manage_dorm(cur, dorm_id):
                flash("Permission denied.", "danger")
                return redirect(url_for("dorm_detail", dorm_id=dorm_id))

            cur.execute("SELECT image_path FROM room_images WHERE dorm_room_id = %s", (dorm_room_id,))
            for img in cur.fetchall():
                delete_physical_file(img["image_path"])

            cur.execute("DELETE FROM dorm_rooms WHERE dorm_room_id = %s", (dorm_room_id,))
            conn.commit()
            flash("Room removed from dorm.", "info")
            return redirect(url_for("manage_dorm_rooms", dorm_id=dorm_id))
    finally:
        conn.close()


# ==============================================================================
# 8. REVIEWS, BOOKMARKS, & VERIFICATION REQUESTS
# ==============================================================================
@app.route("/dorms/<int:dorm_id>/review", methods=["POST"])
@login_required
def submit_review(dorm_id):
    rating_raw = request.form.get("rating", "5")
    comment = request.form.get("comment", "").strip()

    try:
        rating = int(rating_raw)
        if rating < 1 or rating > 5:
            raise ValueError
    except ValueError:
        flash("Rating must be between 1 and 5 stars.", "danger")
        return redirect(url_for("dorm_detail", dorm_id=dorm_id))

    if not comment:
        flash("Please write a comment with your rating.", "danger")
        return redirect(url_for("dorm_detail", dorm_id=dorm_id))

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO reviews (dorm_id, user_id, rating, comment)
                VALUES (%s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE rating = VALUES(rating), comment = VALUES(comment)
                """,
                (dorm_id, session["user_id"], rating, comment),
            )
            conn.commit()
            flash("Your review and star rating have been saved!", "success")
    finally:
        conn.close()

    return redirect(url_for("dorm_detail", dorm_id=dorm_id))


@app.route("/reviews/<int:review_id>/delete", methods=["POST"])
@login_required
def delete_review(review_id):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT dorm_id, user_id FROM reviews WHERE review_id = %s", (review_id,))
            rev = cur.fetchone()
            if not rev:
                abort(404)
            if session.get("role") != "admin" and rev["user_id"] != session.get("user_id"):
                flash("You can only delete your own reviews.", "danger")
                return redirect(url_for("dorm_detail", dorm_id=rev["dorm_id"]))

            cur.execute("DELETE FROM reviews WHERE review_id = %s", (review_id,))
            conn.commit()
            flash("Review deleted.", "info")
            return redirect(url_for("dorm_detail", dorm_id=rev["dorm_id"]))
    finally:
        conn.close()


@app.route("/dorms/<int:dorm_id>/bookmark", methods=["POST"])
@login_required
def toggle_bookmark(dorm_id):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM saved_dorms WHERE user_id = %s AND dorm_id = %s",
                (session["user_id"], dorm_id),
            )
            if cur.fetchone():
                cur.execute(
                    "DELETE FROM saved_dorms WHERE user_id = %s AND dorm_id = %s",
                    (session["user_id"], dorm_id),
                )
                flash("Removed from saved dorms.", "info")
            else:
                cur.execute(
                    "INSERT INTO saved_dorms (user_id, dorm_id) VALUES (%s, %s)",
                    (session["user_id"], dorm_id),
                )
                flash("Dorm saved to your bookmarks!", "success")
            conn.commit()
    finally:
        conn.close()

    return redirect(request.referrer or url_for("dorm_detail", dorm_id=dorm_id))


@app.route("/dashboard")
@login_required
def user_dashboard():
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT d.*, l.landlord_name,
                       (SELECT COUNT(*) FROM dorm_rooms dr WHERE dr.dorm_id = d.dorm_id) AS room_count
                FROM dorms d
                JOIN landlords l ON d.landlord_id = l.landlord_id
                WHERE d.user_id = %s
                ORDER BY d.created_at DESC
                """,
                (session["user_id"],),
            )
            my_dorms = cur.fetchall()

            cur.execute(
                """
                SELECT d.*, u.username AS uploader_name, u.is_verified AS uploader_verified
                FROM saved_dorms sd
                JOIN dorms d ON sd.dorm_id = d.dorm_id
                JOIN users u ON d.user_id = u.user_id
                WHERE sd.user_id = %s
                ORDER BY sd.saved_at DESC
                """,
                (session["user_id"],),
            )
            saved_dorms = cur.fetchall()

            cur.execute(
                "SELECT * FROM verification_requests WHERE user_id = %s ORDER BY created_at DESC LIMIT 1",
                (session["user_id"],),
            )
            latest_request = cur.fetchone()

        return render_template(
            "dashboard.html",
            my_dorms=my_dorms,
            saved_dorms=saved_dorms,
            latest_request=latest_request,
        )
    finally:
        conn.close()


@app.route("/verification/request", methods=["POST"])
@login_required
def submit_verification_request():
    proof_file = request.files.get("proof_document")
    notes = request.form.get("notes", "").strip() or None

    rel_path = save_uploaded_file(proof_file, PROOF_UPLOAD_DIR, "proofs")
    if not rel_path:
        flash("Please upload a valid image file (PNG, JPG, WEBP) as proof.", "danger")
        return redirect(url_for("user_dashboard"))

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO verification_requests (user_id, proof_document, notes, status)
                VALUES (%s, %s, %s, 'pending')
                """,
                (session["user_id"], rel_path, notes),
            )
            conn.commit()
            flash("Verification request submitted! An admin will review it shortly.", "success")
    finally:
        conn.close()

    return redirect(url_for("user_dashboard"))


# ==============================================================================
# 9. ADMIN DATABASE MANAGER (ALL 16 TABLES)
# ==============================================================================
ALLOWED_TABLES = {
    "users",
    "verification_requests",
    "landlords",
    "dorms",
    "dorm_images",
    "rooms",
    "dorm_rooms",
    "room_images",
    "dorm_amenity_categories",
    "dorm_amenities",
    "dorm_has_amenities",
    "room_amenity_categories",
    "room_amenities",
    "room_has_amenities",
    "reviews",
    "saved_dorms",
}


def _get_table_metadata(cur, table_name):
    cur.execute(f"DESCRIBE `{table_name}`")
    columns = cur.fetchall()
    pk_cols = [col["Field"] for col in columns if col["Key"] == "PRI"]
    return columns, pk_cols


@app.route("/admin/verification/<int:request_id>/<action>", methods=["POST"])
@admin_required
def review_verification(request_id, action):
    if action not in ("approve", "reject"):
        abort(400)

    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT user_id FROM verification_requests WHERE request_id = %s", (request_id,))
            req_row = cur.fetchone()
            if not req_row:
                abort(404)

            new_status = "approved" if action == "approve" else "rejected"
            cur.execute(
                """
                UPDATE verification_requests
                SET status = %s, reviewed_by = %s
                WHERE request_id = %s
                """,
                (new_status, session["user_id"], request_id),
            )

            if action == "approve":
                cur.execute(
                    "UPDATE users SET is_verified = 1 WHERE user_id = %s",
                    (req_row["user_id"],),
                )

            conn.commit()
            flash(f"Verification request {new_status}!", "success")
    finally:
        conn.close()

    return redirect(url_for("admin_db_manager", table_name="verification_requests"))


@app.route("/admin/db", defaults={"table_name": "users"})
@app.route("/admin/db/<table_name>")
@admin_required
def admin_db_manager(table_name):
    if table_name not in ALLOWED_TABLES:
        abort(404)

    conn = get_db()
    try:
        with conn.cursor() as cur:
            columns, pk_cols = _get_table_metadata(cur, table_name)
            cur.execute(f"SELECT * FROM `{table_name}`")
            rows = cur.fetchall()

            table_counts = {}
            for tbl in sorted(ALLOWED_TABLES):
                cur.execute(f"SELECT COUNT(*) AS cnt FROM `{tbl}`")
                table_counts[tbl] = cur.fetchone()["cnt"]

        return render_template(
            "admin_db.html",
            table_name=table_name,
            tables=sorted(ALLOWED_TABLES),
            table_counts=table_counts,
            columns=columns,
            pk_cols=pk_cols,
            rows=rows,
        )
    finally:
        conn.close()


@app.route("/admin/db/<table_name>/insert", methods=["POST"])
@admin_required
def admin_db_insert(table_name):
    if table_name not in ALLOWED_TABLES:
        abort(404)

    conn = get_db()
    try:
        with conn.cursor() as cur:
            columns, _ = _get_table_metadata(cur, table_name)
            insert_cols = []
            insert_vals = []

            for col in columns:
                field = col["Field"]
                if "auto_increment" in col["Extra"]:
                    continue
                if field in ("created_at", "updated_at", "uploaded_at", "saved_at") and not request.form.get(field):
                    continue

                raw_val = request.form.get(field)
                if raw_val is None or raw_val == "":
                    if col["Null"] == "YES":
                        insert_cols.append(f"`{field}`")
                        insert_vals.append(None)
                    continue

                if table_name == "users" and field == "password_hash" and not raw_val.startswith(("scrypt:", "pbkdf2:")):
                    raw_val = generate_password_hash(raw_val)

                insert_cols.append(f"`{field}`")
                insert_vals.append(raw_val)

            if not insert_cols:
                flash("No values provided to insert.", "warning")
                return redirect(url_for("admin_db_manager", table_name=table_name))

            placeholders = ", ".join(["%s"] * len(insert_cols))
            col_sql = ", ".join(insert_cols)
            cur.execute(f"INSERT INTO `{table_name}` ({col_sql}) VALUES ({placeholders})", insert_vals)
            conn.commit()
            flash(f"New row inserted into `{table_name}`.", "success")
    except pymysql.MySQLError as e:
        conn.rollback()
        flash(f"Database Error: {e}", "danger")
    finally:
        conn.close()

    return redirect(url_for("admin_db_manager", table_name=table_name))


@app.route("/admin/db/<table_name>/update", methods=["POST"])
@admin_required
def admin_db_update(table_name):
    if table_name not in ALLOWED_TABLES:
        abort(404)

    conn = get_db()
    try:
        with conn.cursor() as cur:
            columns, pk_cols = _get_table_metadata(cur, table_name)
            if not pk_cols:
                flash("Cannot update a table without a primary key.", "danger")
                return redirect(url_for("admin_db_manager", table_name=table_name))

            set_clauses = []
            set_vals = []
            for col in columns:
                field = col["Field"]
                if field in ("created_at", "updated_at", "uploaded_at", "saved_at"):
                    continue
                if field in request.form:
                    val = request.form.get(field)
                    if val == "" and col["Null"] == "YES":
                        val = None
                    if table_name == "users" and field == "password_hash" and val and not val.startswith(("scrypt:", "pbkdf2:")):
                        val = generate_password_hash(val)
                    set_clauses.append(f"`{field}` = %s")
                    set_vals.append(val)

            where_clauses = []
            where_vals = []
            for pk in pk_cols:
                where_clauses.append(f"`{pk}` = %s")
                where_vals.append(request.form.get(f"pk_{pk}"))

            sql = f"UPDATE `{table_name}` SET {', '.join(set_clauses)} WHERE {' AND '.join(where_clauses)}"
            cur.execute(sql, set_vals + where_vals)
            conn.commit()
            flash(f"Row updated in `{table_name}`.", "success")
    except pymysql.MySQLError as e:
        conn.rollback()
        flash(f"Database Error: {e}", "danger")
    finally:
        conn.close()

    return redirect(url_for("admin_db_manager", table_name=table_name))


@app.route("/admin/db/<table_name>/delete", methods=["POST"])
@admin_required
def admin_db_delete(table_name):
    if table_name not in ALLOWED_TABLES:
        abort(404)

    conn = get_db()
    try:
        with conn.cursor() as cur:
            _, pk_cols = _get_table_metadata(cur, table_name)
            where_clauses = []
            where_vals = []
            for pk in pk_cols:
                where_clauses.append(f"`{pk}` = %s")
                where_vals.append(request.form.get(f"pk_{pk}"))

            sql = f"DELETE FROM `{table_name}` WHERE {' AND '.join(where_clauses)}"
            cur.execute(sql, where_vals)
            conn.commit()
            flash(f"Row deleted from `{table_name}`.", "info")
    except pymysql.MySQLError as e:
        conn.rollback()
        flash(f"Database Error: {e}", "danger")
    finally:
        conn.close()

    return redirect(url_for("admin_db_manager", table_name=table_name))


if __name__ == "__main__":
    debug = os.getenv("FLASK_DEBUG", "1") == "1"
    app.run(debug=debug, port=int(os.getenv("PORT", 5001)))