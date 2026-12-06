import hmac
import os
import re
from decimal import Decimal, InvalidOperation

from dotenv import load_dotenv
from flask import Flask, render_template, abort, request, redirect, url_for, session
from werkzeug.datastructures import MultiDict
from werkzeug.security import generate_password_hash, check_password_hash
from db import get_connection
from filters import load_filter_options, read_filters, build_query

load_dotenv(override=True)

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY") or os.urandom(24)


# ---------- Schema self-check (runs once when the app starts) ----------
# The live TiDB database was loaded from an older SQL dump, so it can be missing
# columns the code needs. This only ADDS missing columns or relaxes NOT NULL on an
# old column. It never drops, renames or deletes anything, and is safe to re-run.

REQUIRED_COLUMNS = [
    ("verification_requests", "dorm_name", "VARCHAR(300) NULL"),
    ("verification_requests", "role_claimed", "VARCHAR(100) NULL"),
    ("verification_requests", "proof_notes", "TEXT NULL"),
    ("verification_requests", "submitted_at", "TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"),
    ("verification_requests", "reviewed_at", "TIMESTAMP NULL DEFAULT NULL"),
    ("Dorm", "user_id", "INT NULL"),
]

# Old columns the new verification form no longer fills, so they must accept NULL.
NULLABLE_COLUMNS = [
    ("verification_requests", "proof_document", "VARCHAR(255) NULL"),
]


def _apply_schema_change(cur, sql):
    try:
        cur.execute(sql)
        app.logger.warning("Schema check applied: %s", sql)
    except Exception as exc:  # e.g. another Gunicorn worker made the same change a moment ago
        app.logger.warning("Schema check skipped (%s): %s", exc, sql)


def ensure_schema():
    try:
        conn = get_connection()
    except Exception:
        app.logger.exception("Schema check skipped: could not connect to the database")
        return
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT DATABASE() AS db")
            app.logger.warning("Schema check running on database: %s", cur.fetchone()["db"])
            cur.execute(
                "SELECT TABLE_NAME AS t, COLUMN_NAME AS c, IS_NULLABLE AS n "
                "FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()"
            )
            existing = {(r["t"].lower(), r["c"].lower()): r["n"] for r in cur.fetchall()}

            for table, column, definition in REQUIRED_COLUMNS:
                if (table.lower(), column.lower()) not in existing:
                    _apply_schema_change(cur, f"ALTER TABLE `{table}` ADD COLUMN `{column}` {definition}")

            for table, column, definition in NULLABLE_COLUMNS:
                if existing.get((table.lower(), column.lower())) == "NO":
                    _apply_schema_change(cur, f"ALTER TABLE `{table}` MODIFY COLUMN `{column}` {definition}")
        conn.commit()
    finally:
        conn.close()


ensure_schema()


# ---------- Auth & RBAC ----------

def is_current_user_admin():
    user = session.get("user")
    return bool(session.get("is_admin") or (user and user.get("user_role") == "admin"))


def can_manage_dorm(dorm_owner_id):
    user = session.get("user")
    if is_current_user_admin():
        return True
    if user and dorm_owner_id is not None and user["user_id"] == dorm_owner_id:
        return True
    return False


@app.context_processor
def inject_auth():
    user = session.get("user")
    pending_count = 0
    if user or is_current_user_admin():
        conn = get_connection()
        try:
            with conn.cursor() as cur:
                if user:
                    cur.execute("SELECT is_verified, user_role FROM users WHERE user_id = %s", (user["user_id"],))
                    row = cur.fetchone()
                    if row:
                        user["is_verified"] = bool(row["is_verified"])
                        user["user_role"] = row["user_role"]
                        session["user"] = user
                if is_current_user_admin():
                    cur.execute("SELECT COUNT(*) AS n FROM verification_requests WHERE status = 'pending'")
                    pending_count = cur.fetchone()["n"]
        except Exception:
            pass
        finally:
            conn.close()

    return {
        "is_admin": is_current_user_admin(),
        "current_user": user,
        "pending_verifications_count": pending_count,
    }


@app.before_request
def protect_dorm_management_routes():
    if request.path.startswith("/admin/") and request.path != "/admin/login":
        if not session.get("user") and not session.get("is_admin"):
            return redirect(url_for("login", next=request.path))


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if is_current_user_admin():
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        expected = os.getenv("ADMIN_PASSWORD", "")
        entered = request.form.get("password", "")
        if expected and hmac.compare_digest(entered, expected):
            session["is_admin"] = True
            next_url = request.args.get("next") or ""
            if next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("index"))
        error = "Incorrect admin password."

    return render_template("login.html", error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user"):
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        account_type = request.form.get("account_type") or "student"

        if not username or not email or len(password) < 6:
            error = "Please enter a username, email, and a password (at least 6 characters)."
        else:
            conn = get_connection()
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT user_id FROM users WHERE username = %s OR email = %s",
                        (username, email),
                    )
                    if cur.fetchone():
                        error = "That username or email is already registered."
                    else:
                        pw_hash = generate_password_hash(password)
                        cur.execute(
                            "INSERT INTO users (username, email, password_hash) VALUES (%s, %s, %s)",
                            (username, email, pw_hash),
                        )
                        conn.commit()
                        session["user"] = {
                            "user_id": cur.lastrowid,
                            "username": username,
                            "user_role": "user",
                            "is_verified": False,
                        }
                        if account_type == "landlord":
                            return redirect(url_for("verify_landlord"))
                        return redirect(url_for("index"))
            finally:
                conn.close()

    return render_template("auth_user.html", mode="register", error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user"):
        return redirect(url_for("index"))

    error = None
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        conn = get_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT user_id, username, password_hash, user_role, is_verified FROM users WHERE email = %s",
                    (email,),
                )
                user = cur.fetchone()
        finally:
            conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session["user"] = {
                "user_id": user["user_id"],
                "username": user["username"],
                "user_role": user["user_role"],
                "is_verified": bool(user["is_verified"]),
            }
            if user["user_role"] == "admin":
                session["is_admin"] = True
            next_url = request.args.get("next") or ""
            if next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("index"))
        error = "Invalid email or password."

    return render_template("auth_user.html", mode="login", error=error)


@app.route("/logout")
def logout():
    session.pop("is_admin", None)
    session.pop("user", None)
    return redirect(url_for("index"))


# ---------- Helpers ----------

def peso_text(value):
    """7000 -> ₱7,000   7500.5 -> ₱7,500.50"""
    if value is None:
        return ""
    if value == int(value):
        return f"₱{value:,.0f}"
    return f"₱{value:,.2f}"


def safe_link(value):
    """Keep only real web links (starting with http). Anything else -> None."""
    if value and value.strip().lower().startswith("http"):
        return value.strip()
    return None


def fetch_names(cur, sql, dorm_id):
    """Run a query that returns a 'name' column and give back a plain list."""
    cur.execute(sql, (dorm_id,))
    return [row["name"] for row in cur.fetchall()]


def enrich_dorms_metadata(cur, dorms):
    """Attach cover_image (from dorm_images) and is_verified / owner_username (from users)."""
    if not dorms:
        return dorms

    dorm_ids = [d["dorm_id"] for d in dorms]
    placeholders = ", ".join(["%s"] * len(dorm_ids))

    cur.execute(
        f"""
        SELECT d.dorm_id, u.username AS owner_username, COALESCE(u.is_verified, 0) AS is_verified
        FROM Dorm d
        LEFT JOIN users u ON u.user_id = d.user_id
        WHERE d.dorm_id IN ({placeholders})
        """,
        dorm_ids,
    )
    owner_map = {row["dorm_id"]: row for row in cur.fetchall()}

    cur.execute(
        f"""
        SELECT dorm_id, image_path
        FROM dorm_images
        WHERE dorm_id IN ({placeholders})
        ORDER BY is_cover DESC, dorm_image_id ASC
        """,
        dorm_ids,
    )
    image_map = {}
    for row in cur.fetchall():
        if row["dorm_id"] not in image_map:
            image_map[row["dorm_id"]] = row["image_path"]

    for d in dorms:
        meta = owner_map.get(d["dorm_id"], {})
        d["is_verified"] = bool(meta.get("is_verified", False))
        d["owner_username"] = meta.get("owner_username")
        d["cover_image"] = image_map.get(d["dorm_id"])

    return dorms


@app.template_filter("peso")
def peso(value):
    return peso_text(value)


@app.template_filter("price")
def price(dorm):
    """One price if min == max, otherwise a range."""
    low, high = dorm["dorm_min_rate"], dorm["dorm_max_rate"]
    if low == high:
        return peso_text(low)
    return f"{peso_text(low)} – {peso_text(high)}"


# ---------- SQL ----------

DETAIL_SQL = """
    SELECT d.*, rct.rate_charge_type_name,
           l.street, l.purok, l.sitio, l.barangay, l.city, l.landmark,
           lc.landlord_caretaker_firstname, lc.landlord_caretaker_lastname,
           lc.landlord_caretaker_socmed, lc.consent_to_display, r.role_name,
           dp.pets_allowed, dt.dormer_type, cp.curfew_type,
           vp.visitor_policy_type, rcp.room_cook_policy, ms.min_stay_type,
           u.username AS owner_username, COALESCE(u.is_verified, 0) AS is_verified
    FROM Dorm d
    JOIN rate_charge_type rct        ON rct.rate_charge_type_id = d.rate_charge_type_id
    JOIN dormlocation l              ON l.dormlocation_id = d.dormlocation_id
    JOIN Landlord_caretaker_info lc  ON lc.landlord_caretaker_id = d.landlord_caretaker_id
    JOIN role r                      ON r.role_id = lc.role_id
    LEFT JOIN dorm_policies dp       ON dp.dorm_id = d.dorm_id
    LEFT JOIN dormer_type dt         ON dt.dormer_type_id = dp.dormer_type_id
    LEFT JOIN curfew_policy cp       ON cp.curfew_id = dp.curfew_id
    LEFT JOIN visitor_policy vp      ON vp.visitor_policy_id = dp.visitor_policy_id
    LEFT JOIN room_cooking_policy rcp ON rcp.room_cooking_policy_id = dp.room_cooking_policy_id
    LEFT JOIN min_stay_policy ms     ON ms.min_stay_id = dp.min_stay_id
    LEFT JOIN users u                ON u.user_id = d.user_id
    WHERE d.dorm_id = %s
"""

EDIT_SQL = """
    SELECT d.*,
           l.street, l.purok, l.sitio, l.barangay, l.city, l.landmark,
           lc.landlord_caretaker_firstname, lc.landlord_caretaker_lastname,
           lc.landlord_caretaker_socmed, lc.role_id, lc.consent_to_display,
           dp.dormer_type_id, dp.curfew_id, dp.visitor_policy_id,
           dp.room_cooking_policy_id, dp.min_stay_id, dp.pets_allowed
    FROM Dorm d
    JOIN dormlocation l             ON l.dormlocation_id = d.dormlocation_id
    JOIN Landlord_caretaker_info lc ON lc.landlord_caretaker_id = d.landlord_caretaker_id
    LEFT JOIN dorm_policies dp      ON dp.dorm_id = d.dorm_id
    WHERE d.dorm_id = %s
"""

LIST_SQL = {
    "room_types": """SELECT t.roomtype_name AS name FROM dorm_room_types x
                     JOIN room_types t ON t.roomtype_id = x.roomtype_id
                     WHERE x.dorm_id = %s ORDER BY name""",
    "bed_types": """SELECT t.bed_type_name AS name FROM dorm_bed_types x
                    JOIN bed_types t ON t.bed_type_id = x.bed_type_id
                    WHERE x.dorm_id = %s ORDER BY name""",
    "amenities": """SELECT t.amenity_name AS name FROM dorm_amenities x
                    JOIN amenities t ON t.amenity_id = x.amenity_id
                    WHERE x.dorm_id = %s ORDER BY name""",
    "safety_features": """SELECT t.safety_feature_name AS name FROM dorm_safety_features x
                          JOIN safety_features t ON t.safety_feature_id = x.safety_feature_id
                          WHERE x.dorm_id = %s ORDER BY name""",
    "inclusions": """SELECT t.rate_inclusion_type AS name FROM dorm_rate_inclusions x
                     JOIN monthly_rate_inclusions t ON t.rate_inclusion_id = x.rate_inclusion_id
                     WHERE x.dorm_id = %s ORDER BY name""",
}


# ---------- Pages ----------

@app.route("/")
def index():
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            options = load_filter_options(cur)
            filters = read_filters(request.args, options)
            sql, params = build_query(filters)
            cur.execute(sql, params)
            dorms = cur.fetchall()
            enrich_dorms_metadata(cur, dorms)
    finally:
        conn.close()
    return render_template("index.html", dorms=dorms, options=options, f=filters)


@app.route("/dorm/<int:dorm_id>")
def dorm_detail(dorm_id):
    user = session.get("user")
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(DETAIL_SQL, (dorm_id,))
            dorm = cur.fetchone()
            if dorm is None:
                abort(404)
            lists = {key: fetch_names(cur, sql, dorm_id) for key, sql in LIST_SQL.items()}

            cur.execute(
                """
                SELECT image_path FROM dorm_images
                WHERE dorm_id = %s
                ORDER BY is_cover DESC, dorm_image_id ASC
                LIMIT 1
                """,
                (dorm_id,),
            )
            img_row = cur.fetchone()
            dorm["cover_image"] = img_row["image_path"] if img_row else None
            dorm["is_verified"] = bool(dorm.get("is_verified", False))

            cur.execute(
                """
                SELECT r.review_id, r.user_id, r.rating, r.comment, r.updated_at, u.username, u.is_verified
                FROM reviews r
                JOIN users u ON u.user_id = r.user_id
                WHERE r.dorm_id = %s
                ORDER BY r.updated_at DESC
                """,
                (dorm_id,),
            )
            reviews = cur.fetchall()

            is_saved = False
            user_review = None
            if user:
                cur.execute(
                    "SELECT 1 FROM saved_dorms WHERE user_id = %s AND dorm_id = %s",
                    (user["user_id"], dorm_id),
                )
                is_saved = cur.fetchone() is not None
                for rev in reviews:
                    if rev["user_id"] == user["user_id"]:
                        user_review = rev
                        break
    finally:
        conn.close()

    avg_rating = (
        round(sum(r["rating"] for r in reviews) / len(reviews), 1)
        if reviews
        else None
    )

    utilities_separate = any(i.strip().lower() == "none" for i in lists["inclusions"])
    lists["inclusions"] = [i for i in lists["inclusions"] if i.strip().lower() != "none"]

    parts = (dorm["street"], dorm["purok"], dorm["sitio"], dorm["barangay"], dorm["city"])
    address = ", ".join(p for p in parts if p)

    landlord = None
    if dorm["consent_to_display"]:
        landlord = {
            "name": f'{dorm["landlord_caretaker_firstname"]} {dorm["landlord_caretaker_lastname"]}',
            "link": safe_link(dorm["landlord_caretaker_socmed"]),
        }
    for key in ("landlord_caretaker_firstname", "landlord_caretaker_lastname", "landlord_caretaker_socmed"):
        dorm.pop(key)

    return render_template(
        "dorm.html",
        dorm=dorm,
        address=address,
        landlord=landlord,
        fb_link=safe_link(dorm.get("dorm_fb_page")),
        utilities_separate=utilities_separate,
        reviews=reviews,
        avg_rating=avg_rating,
        is_saved=is_saved,
        user_review=user_review,
        can_manage=can_manage_dorm(dorm.get("user_id")),
        **lists,
    )


@app.route("/dorm/<int:dorm_id>/review", methods=["POST"])
def submit_review(dorm_id):
    user = session.get("user")
    if not user:
        return redirect(url_for("login", next=url_for("dorm_detail", dorm_id=dorm_id)))

    rating_str = request.form.get("rating") or ""
    comment = (request.form.get("comment") or "").strip()

    if rating_str.isdigit() and 1 <= int(rating_str) <= 5 and comment:
        conn = get_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO reviews (dorm_id, user_id, rating, comment)
                    VALUES (%s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE rating = VALUES(rating), comment = VALUES(comment)
                    """,
                    (dorm_id, user["user_id"], int(rating_str), comment),
                )
            conn.commit()
        finally:
            conn.close()

    return redirect(url_for("dorm_detail", dorm_id=dorm_id))


@app.route("/dorm/<int:dorm_id>/review/delete", methods=["POST"])
def delete_review(dorm_id):
    user = session.get("user")
    if not user:
        return redirect(url_for("login"))

    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "DELETE FROM reviews WHERE dorm_id = %s AND user_id = %s",
                (dorm_id, user["user_id"]),
            )
        conn.commit()
    finally:
        conn.close()

    return redirect(url_for("dorm_detail", dorm_id=dorm_id))


@app.route("/dorm/<int:dorm_id>/save", methods=["POST"])
def toggle_save_dorm(dorm_id):
    user = session.get("user")
    if not user:
        return redirect(url_for("login", next=url_for("dorm_detail", dorm_id=dorm_id)))

    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM saved_dorms WHERE user_id = %s AND dorm_id = %s",
                (user["user_id"], dorm_id),
            )
            if cur.fetchone():
                cur.execute(
                    "DELETE FROM saved_dorms WHERE user_id = %s AND dorm_id = %s",
                    (user["user_id"], dorm_id),
                )
            else:
                cur.execute(
                    "INSERT INTO saved_dorms (user_id, dorm_id) VALUES (%s, %s)",
                    (user["user_id"], dorm_id),
                )
        conn.commit()
    finally:
        conn.close()

    return redirect(url_for("dorm_detail", dorm_id=dorm_id))


@app.route("/saved")
def saved_dorms():
    user = session.get("user")
    if not user:
        return redirect(url_for("login", next=url_for("saved_dorms")))

    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT d.*, rct.rate_charge_type_name, l.barangay, l.city, s.saved_at
                FROM saved_dorms s
                JOIN Dorm d ON d.dorm_id = s.dorm_id
                JOIN rate_charge_type rct ON rct.rate_charge_type_id = d.rate_charge_type_id
                JOIN dormlocation l ON l.dormlocation_id = d.dormlocation_id
                WHERE s.user_id = %s
                ORDER BY s.saved_at DESC
                """,
                (user["user_id"],),
            )
            dorms = cur.fetchall()
            enrich_dorms_metadata(cur, dorms)
    finally:
        conn.close()

    return render_template("saved.html", dorms=dorms)


# ---------- Dorm Management: add, edit & delete (RBAC + Row-Level Ownership) ----------

LOOKUPS = {
    "roles": ("role", "role_id", "role_name"),
    "dormer_types": ("dormer_type", "dormer_type_id", "dormer_type"),
    "curfews": ("curfew_policy", "curfew_id", "curfew_type"),
    "visitor_policies": ("visitor_policy", "visitor_policy_id", "visitor_policy_type"),
    "cooking_policies": ("room_cooking_policy", "room_cooking_policy_id", "room_cook_policy"),
    "min_stays": ("min_stay_policy", "min_stay_id", "min_stay_type"),
    "charge_types": ("rate_charge_type", "rate_charge_type_id", "rate_charge_type_name"),
    "room_types": ("room_types", "roomtype_id", "roomtype_name"),
    "bed_types": ("bed_types", "bed_type_id", "bed_type_name"),
    "inclusions": ("monthly_rate_inclusions", "rate_inclusion_id", "rate_inclusion_type"),
    "amenities": ("amenities", "amenity_id", "amenity_name"),
    "safety_features": ("safety_features", "safety_feature_id", "safety_feature_name"),
}

JUNCTIONS = {
    "room_types": ("dorm_room_types", "roomtype_id"),
    "bed_types": ("dorm_bed_types", "bed_type_id"),
    "inclusions": ("dorm_rate_inclusions", "rate_inclusion_id"),
    "amenities": ("dorm_amenities", "amenity_id"),
    "safety_features": ("dorm_safety_features", "safety_feature_id"),
}


def load_lookups(cur):
    """Read every menu list from the database."""
    lookups = {}
    for key, (table, id_col, name_col) in LOOKUPS.items():
        cur.execute(f"SELECT {id_col} AS id, {name_col} AS name FROM {table} ORDER BY {id_col}")
        rows = cur.fetchall()
        if key == "inclusions":
            for row in rows:
                if row["name"].strip().lower() == "none":
                    row["name"] = "None (utilities billed separately)"
        lookups[key] = rows
    return lookups


def load_dorm_form(cur, dorm_id):
    """Fetch existing dorm data and pack it into a MultiDict so admin_form.html
    can pre-fill every input using .get() and .getlist()."""
    cur.execute(EDIT_SQL, (dorm_id,))
    row = cur.fetchone()
    if row is None:
        return None, None

    cur.execute(
        "SELECT image_path FROM dorm_images WHERE dorm_id = %s ORDER BY is_cover DESC, dorm_image_id ASC LIMIT 1",
        (dorm_id,),
    )
    img_row = cur.fetchone()
    cover_image = img_row["image_path"] if img_row else ""

    def s(val):
        return "" if val is None else str(val)

    form = MultiDict({
        "lc_first": s(row["landlord_caretaker_firstname"]),
        "lc_last": s(row["landlord_caretaker_lastname"]),
        "role_id": s(row["role_id"]),
        "lc_socmed": s(row["landlord_caretaker_socmed"]),
        "consent": "1" if row.get("consent_to_display") else "",
        "dorm_name": s(row["dorm_name"]),
        "cover_image": cover_image,
        "contact_number": s(row.get("contact_number")),
        "fb_page": s(row.get("dorm_fb_page")),
        "street": s(row["street"]),
        "purok": s(row["purok"]),
        "sitio": s(row["sitio"]),
        "barangay": s(row["barangay"]),
        "city": s(row["city"]),
        "landmark": s(row["landmark"]),
        "dormer_type_id": s(row["dormer_type_id"]),
        "curfew_id": s(row["curfew_id"]),
        "visitor_policy_id": s(row["visitor_policy_id"]),
        "room_cooking_policy_id": s(row["room_cooking_policy_id"]),
        "min_stay_id": s(row["min_stay_id"]),
        "pets_allowed": s(row["pets_allowed"]),
        "rate_charge_type_id": s(row["rate_charge_type_id"]),
        "min_rate": s(row["dorm_min_rate"]),
        "max_rate": s(row["dorm_max_rate"]),
        "rate_notes": s(row["rate_notes"]),
        "advance_months": s(row["advance_months"]),
        "security_deposit": s(row["security_deposit"]),
    })

    for key, (table, id_col) in JUNCTIONS.items():
        cur.execute(f"SELECT {id_col} AS id FROM {table} WHERE dorm_id = %s", (dorm_id,))
        for item in cur.fetchall():
            form.add(key, str(item["id"]))

    return row, form


def to_decimal(text):
    """'4500' -> Decimal('4500'); anything invalid -> None"""
    try:
        value = Decimal(text)
        return value if value.is_finite() else None
    except (InvalidOperation, ValueError):
        return None


def validate(form, lookups):
    """Check the form. Returns (clean_data, list_of_error_messages)."""
    errors = []
    valid_ids = {key: {row["id"] for row in rows} for key, rows in lookups.items()}

    def get(field):
        return (form.get(field) or "").strip()

    def optional(field):
        return get(field) or None

    def required(field, label):
        value = get(field)
        if not value:
            errors.append(f"{label} is required.")
        return value

    def pick(field, lookup_key, label):
        value = get(field)
        if not value.isdigit() or int(value) not in valid_ids[lookup_key]:
            errors.append(f"Choose an option for {label}.")
            return None
        return int(value)

    def picks(lookup_key):
        chosen = {int(v) for v in form.getlist(lookup_key) if v.isdigit()}
        return sorted(chosen & valid_ids[lookup_key])

    def link(field, label):
        value = optional(field)
        if value and not value.lower().startswith("http"):
            errors.append(f"{label} must start with http (or leave it blank).")
        return value

    d = {
        "lc_first": required("lc_first", "Landlord first name"),
        "lc_last": required("lc_last", "Landlord last name"),
        "role_id": pick("role_id", "roles", "Role"),
        "lc_socmed": link("lc_socmed", "Social media link"),
        "consent": form.get("consent") == "1",
        "dorm_name": required("dorm_name", "Dorm name"),
        "cover_image": link("cover_image", "Cover photo URL"),
        "fb_page": link("fb_page", "Facebook page link"),
        "street": optional("street"),
        "purok": optional("purok"),
        "sitio": optional("sitio"),
        "barangay": required("barangay", "Barangay"),
        "city": required("city", "City"),
        "landmark": optional("landmark"),
        "dormer_type_id": pick("dormer_type_id", "dormer_types", "Who can stay"),
        "curfew_id": pick("curfew_id", "curfews", "Curfew"),
        "visitor_policy_id": pick("visitor_policy_id", "visitor_policies", "Visitors"),
        "room_cooking_policy_id": pick("room_cooking_policy_id", "cooking_policies", "Cooking in room"),
        "min_stay_id": pick("min_stay_id", "min_stays", "Minimum stay"),
        "rate_charge_type_id": pick("rate_charge_type_id", "charge_types", "How the rate is charged"),
        "rate_notes": optional("rate_notes"),
    }

    contact = re.sub(r"[\s-]", "", get("contact_number"))
    if contact and not re.fullmatch(r"09\d{9}", contact):
        errors.append("Contact number must be 11 digits starting with 09 (or leave it blank).")
    d["contact_number"] = contact or None

    d["pets_allowed"] = get("pets_allowed")
    if d["pets_allowed"] not in ("Yes", "No"):
        errors.append("Choose Yes or No for pets.")

    d["min_rate"] = to_decimal(get("min_rate"))
    d["max_rate"] = to_decimal(get("max_rate"))
    if d["min_rate"] is None or d["min_rate"] < 0:
        errors.append("Enter a valid minimum rate.")
    if d["max_rate"] is None or d["max_rate"] < 0:
        errors.append("Enter a valid maximum rate.")
    if d["min_rate"] is not None and d["max_rate"] is not None and d["max_rate"] < d["min_rate"]:
        errors.append("Maximum rate can't be lower than the minimum rate.")

    advance = get("advance_months") or "0"
    if advance.isdigit():
        d["advance_months"] = int(advance)
    else:
        errors.append("Advance months must be a whole number, 0 or more.")

    d["security_deposit"] = to_decimal(get("security_deposit") or "0")
    if d["security_deposit"] is None or d["security_deposit"] < 0:
        errors.append("Security deposit must be 0 or more.")

    for key in JUNCTIONS:
        d[key] = picks(key)
    if not d["room_types"]:
        errors.append("Tick at least one room type.")
    if not d["inclusions"]:
        errors.append("Tick at least one rate inclusion (choose None if utilities are separate).")

    return d, errors


def save_dorm(conn, d, owner_user_id=None):
    """Insert everything in ONE transaction. Nothing is permanent until commit()."""
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO dormlocation (street, purok, sitio, barangay, city, landmark) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (d["street"], d["purok"], d["sitio"], d["barangay"], d["city"], d["landmark"]),
        )
        location_id = cur.lastrowid

        cur.execute(
            "INSERT INTO Landlord_caretaker_info (landlord_caretaker_firstname, "
            "landlord_caretaker_lastname, landlord_caretaker_socmed, role_id, consent_to_display) "
            "VALUES (%s, %s, %s, %s, %s)",
            (d["lc_first"], d["lc_last"], d["lc_socmed"], d["role_id"], d["consent"]),
        )
        landlord_id = cur.lastrowid

        cur.execute(
            "INSERT INTO Dorm (dorm_name, dorm_min_rate, dorm_max_rate, rate_notes, "
            "rate_charge_type_id, advance_months, security_deposit, dormlocation_id, "
            "landlord_caretaker_id, contact_number, dorm_fb_page, user_id) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (d["dorm_name"], d["min_rate"], d["max_rate"], d["rate_notes"],
             d["rate_charge_type_id"], d["advance_months"], d["security_deposit"],
             location_id, landlord_id, d["contact_number"], d["fb_page"], owner_user_id),
        )
        dorm_id = cur.lastrowid

        if d["cover_image"]:
            cur.execute(
                "INSERT INTO dorm_images (dorm_id, image_path, is_cover) VALUES (%s, %s, TRUE)",
                (dorm_id, d["cover_image"]),
            )

        cur.execute(
            "INSERT INTO dorm_policies (dorm_id, dormer_type_id, curfew_id, visitor_policy_id, "
            "room_cooking_policy_id, min_stay_id, pets_allowed) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (dorm_id, d["dormer_type_id"], d["curfew_id"], d["visitor_policy_id"],
             d["room_cooking_policy_id"], d["min_stay_id"], d["pets_allowed"]),
        )

        for key, (table, id_col) in JUNCTIONS.items():
            rows = [(dorm_id, item_id) for item_id in d[key]]
            if rows:
                cur.executemany(f"INSERT INTO {table} (dorm_id, {id_col}) VALUES (%s, %s)", rows)

    conn.commit()
    return dorm_id


def update_dorm(conn, dorm_id, location_id, landlord_id, d):
    """Update all tables and replace junction rows in ONE transaction."""
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE dormlocation SET street=%s, purok=%s, sitio=%s, barangay=%s, city=%s, landmark=%s "
            "WHERE dormlocation_id=%s",
            (d["street"], d["purok"], d["sitio"], d["barangay"], d["city"], d["landmark"], location_id),
        )

        cur.execute(
            "UPDATE Landlord_caretaker_info SET landlord_caretaker_firstname=%s, "
            "landlord_caretaker_lastname=%s, landlord_caretaker_socmed=%s, role_id=%s, consent_to_display=%s "
            "WHERE landlord_caretaker_id=%s",
            (d["lc_first"], d["lc_last"], d["lc_socmed"], d["role_id"], d["consent"], landlord_id),
        )

        cur.execute(
            "UPDATE Dorm SET dorm_name=%s, dorm_min_rate=%s, dorm_max_rate=%s, rate_notes=%s, "
            "rate_charge_type_id=%s, advance_months=%s, security_deposit=%s, "
            "contact_number=%s, dorm_fb_page=%s WHERE dorm_id=%s",
            (d["dorm_name"], d["min_rate"], d["max_rate"], d["rate_notes"],
             d["rate_charge_type_id"], d["advance_months"], d["security_deposit"],
             d["contact_number"], d["fb_page"], dorm_id),
        )

        cur.execute("DELETE FROM dorm_images WHERE dorm_id = %s AND is_cover = TRUE", (dorm_id,))
        if d["cover_image"]:
            cur.execute(
                "INSERT INTO dorm_images (dorm_id, image_path, is_cover) VALUES (%s, %s, TRUE)",
                (dorm_id, d["cover_image"]),
            )

        cur.execute(
            "UPDATE dorm_policies SET dormer_type_id=%s, curfew_id=%s, visitor_policy_id=%s, "
            "room_cooking_policy_id=%s, min_stay_id=%s, pets_allowed=%s WHERE dorm_id=%s",
            (d["dormer_type_id"], d["curfew_id"], d["visitor_policy_id"],
             d["room_cooking_policy_id"], d["min_stay_id"], d["pets_allowed"], dorm_id),
        )

        for key, (table, id_col) in JUNCTIONS.items():
            cur.execute(f"DELETE FROM {table} WHERE dorm_id = %s", (dorm_id,))
            rows = [(dorm_id, item_id) for item_id in d[key]]
            if rows:
                cur.executemany(f"INSERT INTO {table} (dorm_id, {id_col}) VALUES (%s, %s)", rows)

    conn.commit()


def remove_dorm(conn, dorm_id, location_id, landlord_id):
    """Delete junction rows, policies, Dorm, and unused location/landlord in ONE transaction."""
    with conn.cursor() as cur:
        for table, _ in JUNCTIONS.values():
            cur.execute(f"DELETE FROM {table} WHERE dorm_id = %s", (dorm_id,))

        cur.execute("DELETE FROM dorm_images WHERE dorm_id = %s", (dorm_id,))
        cur.execute("DELETE FROM dorm_policies WHERE dorm_id = %s", (dorm_id,))
        cur.execute("DELETE FROM Dorm WHERE dorm_id = %s", (dorm_id,))

        cur.execute("SELECT COUNT(*) AS n FROM Dorm WHERE dormlocation_id = %s", (location_id,))
        if cur.fetchone()["n"] == 0:
            cur.execute("DELETE FROM dormlocation WHERE dormlocation_id = %s", (location_id,))

        cur.execute("SELECT COUNT(*) AS n FROM Dorm WHERE landlord_caretaker_id = %s", (landlord_id,))
        if cur.fetchone()["n"] == 0:
            cur.execute("DELETE FROM Landlord_caretaker_info WHERE landlord_caretaker_id = %s", (landlord_id,))

    conn.commit()


@app.route("/admin/dorm/new", methods=["GET", "POST"])
def add_dorm():
    errors = []
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            lookups = load_lookups(cur)

        if request.method == "POST":
            data, errors = validate(request.form, lookups)
            if not errors:
                try:
                    user = session.get("user")
                    owner_id = user["user_id"] if user else None
                    dorm_id = save_dorm(conn, data, owner_user_id=owner_id)
                    return redirect(url_for("dorm_detail", dorm_id=dorm_id))
                except Exception:
                    conn.rollback()
                    app.logger.exception("Saving the dorm failed")
                    errors = ["Something went wrong while saving, so nothing was saved. "
                              "Your answers are still here. Please try again."]
    finally:
        conn.close()

    return render_template("admin_form.html", lookups=lookups, form=request.form, errors=errors, editing=False)


@app.route("/admin/dorm/<int:dorm_id>/edit", methods=["GET", "POST"])
def edit_dorm(dorm_id):
    errors = []
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            lookups = load_lookups(cur)
            existing, form_data = load_dorm_form(cur, dorm_id)
            if existing is None:
                abort(404)
            if not can_manage_dorm(existing.get("user_id")):
                abort(403)

        if request.method == "POST":
            form_data = request.form
            data, errors = validate(request.form, lookups)
            if not errors:
                try:
                    update_dorm(
                        conn,
                        dorm_id,
                        existing["dormlocation_id"],
                        existing["landlord_caretaker_id"],
                        data,
                    )
                    return redirect(url_for("dorm_detail", dorm_id=dorm_id))
                except Exception:
                    conn.rollback()
                    app.logger.exception("Updating the dorm failed")
                    errors = ["Something went wrong while updating, so nothing was changed. "
                              "Your answers are still here. Please try again."]
    finally:
        conn.close()

    return render_template(
        "admin_form.html",
        lookups=lookups,
        form=form_data,
        errors=errors,
        editing=True,
        dorm_id=dorm_id,
    )


@app.route("/admin/dorm/<int:dorm_id>/delete", methods=["GET", "POST"])
def delete_dorm(dorm_id):
    error = None
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT dorm_id, dorm_name, dormlocation_id, landlord_caretaker_id, user_id "
                "FROM Dorm WHERE dorm_id = %s",
                (dorm_id,),
            )
            dorm = cur.fetchone()
            if dorm is None:
                abort(404)
            if not can_manage_dorm(dorm.get("user_id")):
                abort(403)

        if request.method == "POST":
            try:
                remove_dorm(conn, dorm_id, dorm["dormlocation_id"], dorm["landlord_caretaker_id"])
                return redirect(url_for("index"))
            except Exception:
                conn.rollback()
                app.logger.exception("Deleting the dorm failed")
                error = "Something went wrong while deleting, so nothing was removed. Please try again."
    finally:
        conn.close()

    return render_template("confirm_delete.html", dorm=dorm, error=error)

# ---------- My Listings dashboard ----------

@app.route("/my-listings")
def my_listings():
    user = session.get("user")
    admin = is_current_user_admin()
    if not user and not admin:
        return redirect(url_for("login", next=url_for("my_listings")))

    sql = """
        SELECT d.dorm_id, d.dorm_name, d.dorm_min_rate, d.dorm_max_rate, d.user_id,
               rct.rate_charge_type_name, l.sitio, l.barangay, l.city
        FROM Dorm d
        JOIN rate_charge_type rct ON rct.rate_charge_type_id = d.rate_charge_type_id
        JOIN dormlocation l       ON l.dormlocation_id = d.dormlocation_id
    """
    params = ()
    if not admin:
        # Regular users only see the dorms they uploaded
        sql += " WHERE d.user_id = %s"
        params = (user["user_id"],)
    sql += " ORDER BY d.dorm_id DESC"

    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            dorms = cur.fetchall()
            enrich_dorms_metadata(cur, dorms)
    finally:
        conn.close()

    return render_template("my_listings.html", dorms=dorms, showing_all=admin)

# ---------- Landlord Verification Workflow ----------

@app.route("/verify", methods=["GET", "POST"])
def verify_landlord():
    user = session.get("user")
    if not user:
        return redirect(url_for("login", next=url_for("verify_landlord")))

    error = None
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT * FROM verification_requests WHERE user_id = %s ORDER BY request_id DESC LIMIT 1",
                (user["user_id"],),
            )
            existing_request = cur.fetchone()

            if request.method == "POST":
                dorm_name = (request.form.get("dorm_name") or "").strip()
                role_claimed = (request.form.get("role_claimed") or "").strip()
                proof_notes = (request.form.get("proof_notes") or "").strip()

                if not dorm_name or not proof_notes:
                    error = "Please enter your dorm name and proof of ownership."
                else:
                    cur.execute(
                        """
                        INSERT INTO verification_requests (user_id, dorm_name, role_claimed, proof_notes)
                        VALUES (%s, %s, %s, %s)
                        """,
                        (user["user_id"], dorm_name, role_claimed, proof_notes),
                    )
                    conn.commit()
                    return redirect(url_for("verify_landlord"))
    finally:
        conn.close()

    return render_template("verify_landlord.html", existing_request=existing_request, error=error)


@app.route("/admin/verifications")
def admin_verifications():
    if not is_current_user_admin():
        abort(403)

    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT vr.*, u.username, u.email
                FROM verification_requests vr
                JOIN users u ON u.user_id = vr.user_id
                ORDER BY FIELD(vr.status, 'pending', 'approved', 'rejected'), vr.request_id DESC
                """
            )
            requests_list = cur.fetchall()
    finally:
        conn.close()

    return render_template("admin_verifications.html", requests_list=requests_list)


@app.route("/admin/verifications/<int:request_id>/<action>", methods=["POST"])
def decide_verification(request_id, action):
    if not is_current_user_admin() or action not in ("approve", "reject"):
        abort(403)

    new_status = "approved" if action == "approve" else "rejected"
    conn = get_connection()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT user_id FROM verification_requests WHERE request_id = %s", (request_id,))
            req_row = cur.fetchone()
            if req_row:
                cur.execute(
                    "UPDATE verification_requests SET status = %s, reviewed_at = NOW() WHERE request_id = %s",
                    (new_status, request_id),
                )
                if action == "approve":
                    cur.execute("UPDATE users SET is_verified = TRUE WHERE user_id = %s", (req_row["user_id"],))
        conn.commit()
    finally:
        conn.close()

    return redirect(url_for("admin_verifications"))


# ---------- Friendly error pages ----------

@app.errorhandler(403)
def forbidden(error):
    return render_template("404.html"), 403


@app.errorhandler(404)
def not_found(error):
    return render_template("404.html"), 404


@app.errorhandler(500)
def server_error(error):
    # Flask has already written the full traceback to the server log (Render > Logs).
    return render_template("500.html"), 500


# ---------- Start the app (this must stay at the very bottom) ----------

if __name__ == "__main__":
    debug = os.getenv("FLASK_DEBUG", "1") == "1"
    app.run(debug=debug, port=int(os.getenv("PORT", 5001)))
```[cite: 4]

### Important Next Step
Because this `app.py` imports `db.py`, `filters.py`, and renders templates (`dorm.html`, `admin_form.html`, `auth_user.html`, `my_listings.html`, `verify_landlord.html`, `admin_verifications.html`), **make sure you also copy `db.py`, `filters.py`, and the `templates/` folder from `Downloads`** into `D:\Users\Acer Nitro 5\Documents\SettleUP` before running `git push origin main`[cite: 4, 7].

Paste `db.py` from `Downloads` next so we can verify its TiDB Cloud SSL connection settings before you push.