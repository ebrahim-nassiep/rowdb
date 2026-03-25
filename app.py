#!/usr/bin/env python3
"""
ROW Member OSINT Dashboard — Flask + SuperTokens
=================================================
Authentication:
  - Admin: email/password login (local account, created on first run)
  - Users: Microsoft Active Directory (OIDC) — requires admin approval


Environment variables (set in .env):
  SUPERTOKENS_CONNECTION_URI  - SuperTokens core URL (default: http://localhost:3567)
  SUPERTOKENS_API_KEY         - SuperTokens API key (optional for dev)
  APP_DOMAIN                  - Your app domain (default: http://localhost:8788)
  API_DOMAIN                  - Your API domain (default: http://localhost:8788)
  AD_CLIENT_ID                - Azure AD app client ID
  AD_CLIENT_SECRET            - Azure AD app client secret
  AD_DIRECTORY_ID             - Azure AD tenant/directory ID
  ADMIN_EMAIL                 - Admin email (default: admin@row-osint.local)
  ADMIN_PASSWORD              - Admin password (default: changeme123)
"""

import os
import json
import sqlite3
from pathlib import Path

from dotenv import load_dotenv
load_dotenv(Path(__file__).parent / ".env")

from flask import Flask, request, jsonify, send_file, g
from flask_cors import CORS

from supertokens_python import init, InputAppInfo, SupertokensConfig
from supertokens_python.recipe import (
    thirdparty,
    emailpassword,
    session,
    dashboard,
    userroles,
)
from supertokens_python.recipe.thirdparty import ProviderInput, ProviderConfig, ProviderClientConfig, SignInAndUpFeature
from supertokens_python.recipe.session.framework.flask import verify_session
from supertokens_python.recipe.session import SessionContainer
from supertokens_python.recipe.userroles.asyncio import add_role_to_user, get_roles_for_user, create_new_role_or_add_permissions
from supertokens_python.recipe.emailpassword.asyncio import sign_up as ep_sign_up
from supertokens_python import get_all_cors_headers
from supertokens_python.framework.flask import Middleware
import asyncio

# ── Config ──────────────────────────────────────────────────────────────────

DIR = Path(__file__).parent
DB_PATH = DIR / "row_members.db"
HTML_PATH = DIR / "ROW_OSINT_App.html"

APP_DOMAIN = os.environ.get("APP_DOMAIN", "http://localhost:8788")
API_DOMAIN = os.environ.get("API_DOMAIN", "http://localhost:8788")
ST_URI = os.environ.get("SUPERTOKENS_CONNECTION_URI", "http://localhost:3567")
ST_API_KEY = os.environ.get("SUPERTOKENS_API_KEY", "")
AD_CLIENT_ID = os.environ.get("AD_CLIENT_ID", "")
AD_CLIENT_SECRET = os.environ.get("AD_CLIENT_SECRET", "")
AD_DIRECTORY_ID = os.environ.get("AD_DIRECTORY_ID", "")
ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@row-osint.local")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "changeme123")

# ── SuperTokens Init ───────────────────────────────────────────────────────

providers = []
if AD_CLIENT_ID and AD_DIRECTORY_ID:
    providers.append(
        ProviderInput(
            config=ProviderConfig(
                third_party_id="active-directory",
                name="Microsoft",
                clients=[
                    ProviderClientConfig(
                        client_id=AD_CLIENT_ID,
                        client_secret=AD_CLIENT_SECRET,
                    ),
                ],
                oidc_discovery_endpoint=f"https://login.microsoftonline.com/{AD_DIRECTORY_ID}/v2.0/.well-known/openid-configuration",
            ),
        ),
    )

recipe_list = [
    emailpassword.init(),
    session.init(),
    userroles.init(),
    dashboard.init(),
]

if providers:
    recipe_list.insert(0, thirdparty.init(
        sign_in_and_up_feature=SignInAndUpFeature(providers=providers)
    ))

st_config = SupertokensConfig(connection_uri=ST_URI)
if ST_API_KEY:
    st_config = SupertokensConfig(connection_uri=ST_URI, api_key=ST_API_KEY)

init(
    app_info=InputAppInfo(
        app_name="ROW OSINT Dashboard",
        api_domain=API_DOMAIN,
        website_domain=APP_DOMAIN,
        api_base_path="/auth",
        website_base_path="/auth",
    ),
    supertokens_config=st_config,
    framework="flask",
    recipe_list=recipe_list,
)

# ── Flask App ──────────────────────────────────────────────────────────────

app = Flask(__name__)
Middleware(app)
CORS(
    app,
    origins=[APP_DOMAIN],
    supports_credentials=True,
    allow_headers=["Content-Type"] + get_all_cors_headers(),
)

# ── Helpers ────────────────────────────────────────────────────────────────

def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(str(DB_PATH))
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db:
        db.close()


def run_async(coro):
    """Run async SuperTokens calls from sync Flask handlers."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


def ensure_admin_exists():
    """Create admin account and roles on first run."""
    try:
        run_async(create_new_role_or_add_permissions("admin", ["read", "write", "approve"]))
        run_async(create_new_role_or_add_permissions("user", ["read"]))
        run_async(create_new_role_or_add_permissions("pending", []))

        # Try to create admin account
        result = run_async(ep_sign_up("public", ADMIN_EMAIL, ADMIN_PASSWORD))
        if hasattr(result, "user"):
            run_async(add_role_to_user("public", result.user.id, "admin"))
            print(f"Admin account created: {ADMIN_EMAIL}")
        else:
            print(f"Admin account already exists: {ADMIN_EMAIL}")
    except Exception as e:
        print(f"Admin setup note: {e}")


def is_admin(session: SessionContainer):
    """Check if session user has admin role."""
    user_id = session.get_user_id()
    result = run_async(get_roles_for_user("public", user_id))
    return "admin" in (result.roles if hasattr(result, "roles") else [])


def is_approved(session: SessionContainer):
    """Check if session user is approved (admin or user role, not pending)."""
    user_id = session.get_user_id()
    result = run_async(get_roles_for_user("public", user_id))
    roles = result.roles if hasattr(result, "roles") else []
    return "admin" in roles or "user" in roles


# ── Approval tracking (SQLite) ─────────────────────────────────────────────

def init_approval_table():
    conn = sqlite3.connect(str(DB_PATH))
    conn.execute("""
        CREATE TABLE IF NOT EXISTS user_approvals (
            user_id TEXT PRIMARY KEY,
            email TEXT,
            status TEXT DEFAULT 'pending',
            approved_by TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            approved_at TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()


# ── Routes: Static ─────────────────────────────────────────────────────────

@app.route("/")
def index():
    return send_file(str(HTML_PATH))


# ── Routes: Auth Status ────────────────────────────────────────────────────

@app.route("/api/auth-status")
@verify_session()
def auth_status():
    s: SessionContainer = g.supertokens
    user_id = s.get_user_id()
    roles_result = run_async(get_roles_for_user("public", user_id))
    roles = roles_result.roles if hasattr(roles_result, "roles") else []
    return jsonify({
        "authenticated": True,
        "user_id": user_id,
        "roles": roles,
        "is_admin": "admin" in roles,
        "is_approved": "admin" in roles or "user" in roles,
    })


# ── Routes: Admin — User Approval ──────────────────────────────────────────

@app.route("/api/admin/pending-users")
@verify_session()
def pending_users():
    s: SessionContainer = g.supertokens
    if not is_admin(s):
        return jsonify({"error": "admin only"}), 403
    conn = get_db()
    rows = conn.execute("SELECT * FROM user_approvals WHERE status = 'pending' ORDER BY created_at DESC").fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/admin/approve-user", methods=["POST"])
@verify_session()
def approve_user():
    s: SessionContainer = g.supertokens
    if not is_admin(s):
        return jsonify({"error": "admin only"}), 403
    data = request.json
    target_user_id = data.get("user_id")
    if not target_user_id:
        return jsonify({"error": "missing user_id"}), 400

    # Grant user role
    run_async(add_role_to_user("public", target_user_id, "user"))

    conn = get_db()
    conn.execute(
        "UPDATE user_approvals SET status = 'approved', approved_by = ?, approved_at = CURRENT_TIMESTAMP WHERE user_id = ?",
        (s.get_user_id(), target_user_id),
    )
    conn.commit()
    return jsonify({"ok": True})


@app.route("/api/admin/reject-user", methods=["POST"])
@verify_session()
def reject_user():
    s: SessionContainer = g.supertokens
    if not is_admin(s):
        return jsonify({"error": "admin only"}), 403
    data = request.json
    target_user_id = data.get("user_id")
    if not target_user_id:
        return jsonify({"error": "missing user_id"}), 400
    conn = get_db()
    conn.execute("UPDATE user_approvals SET status = 'rejected' WHERE user_id = ?", (target_user_id,))
    conn.commit()
    return jsonify({"ok": True})


# ── Routes: Data API (protected) ──────────────────────────────────────────

@app.route("/api/filters")
@verify_session()
def api_filters():
    s: SessionContainer = g.supertokens
    if not is_approved(s):
        return jsonify({"error": "awaiting approval"}), 403
    conn = get_db()
    countries = [r[0] for r in conn.execute("SELECT DISTINCT country FROM members WHERE country != '' ORDER BY country")]
    statuses = [r[0] for r in conn.execute("SELECT DISTINCT member_status FROM members WHERE member_status != '' ORDER BY member_status")]
    return jsonify({"countries": countries, "statuses": statuses})


@app.route("/api/search")
@verify_session()
def api_search():
    s: SessionContainer = g.supertokens
    if not is_approved(s):
        return jsonify({"error": "awaiting approval"}), 403

    q = request.args.get("q", "")
    country = request.args.get("country", "")
    status = request.args.get("status", "")

    sql = "SELECT * FROM members WHERE 1=1"
    params = []
    if q:
        sql += """ AND (
            company LIKE ? OR contact_name LIKE ? OR contact_email LIKE ? OR
            market_segment LIKE ? OR company_description LIKE ? OR
            contact_title LIKE ? OR country LIKE ? OR hq_location LIKE ? OR
            linkedin LIKE ?
        )"""
        like = f"%{q}%"
        params.extend([like] * 9)
    if country:
        sql += " AND country = ?"
        params.append(country)
    if status:
        sql += " AND member_status = ?"
        params.append(status)
    sql += " ORDER BY company"

    conn = get_db()
    rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
    return jsonify(rows)


@app.route("/api/member")
@verify_session()
def api_get_member():
    s: SessionContainer = g.supertokens
    if not is_approved(s):
        return jsonify({"error": "awaiting approval"}), 403
    mid = request.args.get("id")
    if not mid:
        return jsonify({"error": "missing id"}), 400
    conn = get_db()
    row = conn.execute("SELECT * FROM members WHERE id = ?", (mid,)).fetchone()
    return jsonify(dict(row)) if row else (jsonify({"error": "not found"}), 404)


@app.route("/api/member", methods=["PUT"])
@verify_session()
def api_update_member():
    s: SessionContainer = g.supertokens
    if not is_approved(s):
        return jsonify({"error": "awaiting approval"}), 403
    payload = request.json
    mid = payload.get("id")
    if not mid:
        return jsonify({"error": "missing id"}), 400
    editable_fields = [
        "company", "country", "member_status", "contact_name",
        "contact_title", "contact_email", "tel", "website",
        "linkedin", "company_description", "market_segment",
        "hq_location", "outreach_angle", "deep_research"
    ]
    updates = {f: payload[f] for f in editable_fields if f in payload}
    if not updates:
        return jsonify({"error": "no fields to update"}), 400
    conn = get_db()
    set_clause = ", ".join(f"{k} = ?" for k in updates)
    values = list(updates.values()) + [mid]
    conn.execute(f"UPDATE members SET {set_clause} WHERE id = ?", values)
    conn.commit()
    return jsonify({"ok": True, "updated": list(updates.keys())})


@app.route("/api/export-pdf")
@verify_session()
def api_export_pdf():
    s: SessionContainer = g.supertokens
    if not is_approved(s):
        return jsonify({"error": "awaiting approval"}), 403
    mid = request.args.get("id")
    export_all = request.args.get("all") == "1"

    from export_pdf import export_pdf
    conn = get_db()
    if mid:
        rows = conn.execute("SELECT * FROM members WHERE id = ?", (mid,)).fetchall()
    elif export_all:
        rows = conn.execute("SELECT * FROM members ORDER BY company").fetchall()
    else:
        rows = conn.execute("SELECT * FROM members WHERE deep_research != '' AND deep_research IS NOT NULL ORDER BY company").fetchall()

    members = [dict(r) for r in rows]
    if not members:
        return jsonify({"error": "no members found"}), 404

    import tempfile
    tmp = tempfile.NamedTemporaryFile(suffix=".pdf", delete=False)
    tmp.close()
    export_pdf(members, tmp.name)
    return send_file(tmp.name, mimetype="application/pdf", as_attachment=True, download_name="ROW_OSINT_Report.pdf")


# ── Main ────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    init_approval_table()
    ensure_admin_exists()
    print(f"\n  ROW Member OSINT Dashboard")
    print(f"  App:   {APP_DOMAIN}")
    print(f"  Auth:  {APP_DOMAIN}/auth")
    print(f"  Admin: {ADMIN_EMAIL} / {ADMIN_PASSWORD}")
    print(f"  SuperTokens Dashboard: {APP_DOMAIN}/auth/dashboard")
    print(f"  Press Ctrl+C to stop.\n")
    app.run(host="0.0.0.0", port=8788, debug=False)
