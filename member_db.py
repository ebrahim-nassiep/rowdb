#!/usr/bin/env python3
"""ROW Member Database - Local Web App for macOS"""

import sqlite3
import os
import json
import webbrowser
import csv
import io
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(DIR, "row_members.db")
CSV_PATH = os.path.join(DIR, "ROW DB AI WORKBOOK.csv")
PORT = 8788

# ── Database Setup ──────────────────────────────────────────────────────────

def import_csv_to_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("DROP TABLE IF EXISTS members") # Ensure a clean slate
    cur.execute("""
        CREATE TABLE members (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            member_status TEXT,
            company TEXT,
            country TEXT,
            level TEXT,
            chapter TEXT,
            categories TEXT,
            contact_name TEXT,
            contact_title TEXT,
            tel TEXT,
            contact_email TEXT,
            website TEXT,
            linkedin TEXT,
            company_description TEXT,
            market_segment TEXT,
            hq_location TEXT,
            outreach_angle TEXT,
            deep_research TEXT DEFAULT ''
        )
    """)

    with open(CSV_PATH, 'r', encoding='utf-8') as f:
        reader = csv.reader(f, delimiter=';') # Specify semicolon as delimiter
        header = next(reader) # Skip header row
        inserted = 0
        for row in reader:
            if not any(row): # Skip empty rows
                continue
            # pad row with empty strings if it's shorter than header
            row.extend([''] * (len(header) - len(row)))
            
            cur.execute(
                """INSERT INTO members (
                    company, member_status, country, website, hq_location, market_segment,
                    contact_name, contact_title, contact_email, linkedin, company_description, outreach_angle
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    row[0], row[1], row[2], row[3], row[4], row[5],
                    row[6], row[7], row[8], row[9], row[10], row[11]
                )
            )
            inserted += 1
    
    conn.commit()
    conn.close()
    return inserted


# ── HTML Frontend ───────────────────────────────────────────────────────────

with open(os.path.join(DIR, 'ROW_OSINT_App.html'), 'r') as f:
    HTML_PAGE = f.read()


# ── HTTP Server ─────────────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass  # Suppress request logs

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/" or parsed.path == "":
            self._respond(200, "text/html", HTML_PAGE)

        elif parsed.path == "/api/filters":
            conn = sqlite3.connect(DB_PATH)
            cur = conn.cursor()
            countries = [r[0] for r in cur.execute("SELECT DISTINCT country FROM members WHERE country != '' ORDER BY country")]
            statuses = [r[0] for r in cur.execute("SELECT DISTINCT member_status FROM members WHERE member_status != '' ORDER BY member_status")]
            conn.close()
            self._respond(200, "application/json", json.dumps({"countries": countries, "statuses": statuses}))

        elif parsed.path == "/api/search":
            qs = parse_qs(parsed.query)
            q = qs.get("q", [""])[0]
            country = qs.get("country", [""])[0]
            status = qs.get("status", [""])[0]

            sql = "SELECT * FROM members WHERE 1=1"
            params = []
            if q:
                sql += """ AND (
                    company LIKE ? OR
                    contact_name LIKE ? OR
                    contact_email LIKE ? OR
                    market_segment LIKE ? OR
                    company_description LIKE ? OR
                    contact_title LIKE ? OR
                    country LIKE ? OR
                    hq_location LIKE ?
                )"""
                like = f"%{q}%"
                params.extend([like] * 8)
            if country:
                sql += " AND country = ?"
                params.append(country)
            if status:
                sql += " AND member_status = ?"
                params.append(status)
            sql += " ORDER BY company"

            conn = sqlite3.connect(DB_PATH)
            conn.row_factory = sqlite3.Row
            rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
            conn.close()
            self._respond(200, "application/json", json.dumps(rows))

        elif parsed.path == "/api/csv-template":
            header = "Company,Status,Country,Website,HQ Location,Market Segment,Contact Name,Contact Title,Contact Email,LinkedIn,Description,Outreach Angle,Deep Research\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Disposition", "attachment; filename=row_members_template.csv")
            self.end_headers()
            self.wfile.write(header.encode())
            return

        elif parsed.path == "/api/export-pdf":
            qs = parse_qs(parsed.query)
            mid = qs.get("id", [None])[0]
            export_all = qs.get("all", ["0"])[0] == "1"
            try:
                from export_pdf import export_pdf
                conn = sqlite3.connect(DB_PATH)
                conn.row_factory = sqlite3.Row
                if mid:
                    rows = conn.execute("SELECT * FROM members WHERE id = ?", (mid,)).fetchall()
                elif export_all:
                    rows = conn.execute("SELECT * FROM members ORDER BY company").fetchall()
                else:
                    rows = conn.execute("SELECT * FROM members WHERE deep_research != '' AND deep_research IS NOT NULL ORDER BY company").fetchall()
                conn.close()
                members = [dict(r) for r in rows]
                if not members:
                    self._respond(404, "application/json", json.dumps({"error": "no members found"}))
                    return
                import tempfile
                tmp = tempfile.NamedTemporaryFile(suffix='.pdf', delete=False)
                tmp.close()
                export_pdf(members, tmp.name)
                with open(tmp.name, 'rb') as f:
                    pdf_data = f.read()
                os.unlink(tmp.name)
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Disposition", f"attachment; filename=ROW_OSINT_Report.pdf")
                self.end_headers()
                self.wfile.write(pdf_data)
            except Exception as e:
                self._respond(500, "application/json", json.dumps({"error": str(e)}))
            return

        elif parsed.path == "/api/member" and parsed.query:
            qs = parse_qs(parsed.query)
            mid = qs.get("id", [None])[0]
            if mid:
                conn = sqlite3.connect(DB_PATH)
                conn.row_factory = sqlite3.Row
                row = conn.execute("SELECT * FROM members WHERE id = ?", (mid,)).fetchone()
                conn.close()
                if row:
                    self._respond(200, "application/json", json.dumps(dict(row)))
                else:
                    self._respond(404, "application/json", json.dumps({"error": "not found"}))
            else:
                self._respond(400, "application/json", json.dumps({"error": "missing id"}))

        else:
            self._respond(404, "text/plain", "Not found")

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/import-csv":
            content_type = self.headers.get("Content-Type", "")
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)

            # Parse multipart form data to extract file
            if "multipart/form-data" in content_type:
                import re as _re
                boundary = content_type.split("boundary=")[1].strip()
                parts = body.split(f"--{boundary}".encode())
                csv_data = None
                mode = "append"
                for part in parts:
                    if b"Content-Disposition" in part:
                        if b'name="file"' in part:
                            # Extract file content after double newline
                            idx = part.find(b"\r\n\r\n")
                            if idx >= 0:
                                csv_data = part[idx+4:].rstrip(b"\r\n--")
                        elif b'name="mode"' in part:
                            idx = part.find(b"\r\n\r\n")
                            if idx >= 0:
                                mode = part[idx+4:].strip().decode()

                if not csv_data:
                    self._respond(400, "application/json", json.dumps({"error": "no CSV file found"}))
                    return

                try:
                    text = csv_data.decode("utf-8-sig")
                    reader = csv.DictReader(io.StringIO(text))

                    # Map CSV headers to DB columns
                    col_map = {
                        "Company": "company", "Status": "member_status",
                        "Country": "country", "Website": "website",
                        "HQ Location": "hq_location", "Market Segment": "market_segment",
                        "Contact Name": "contact_name", "Contact Title": "contact_title",
                        "Contact Email": "contact_email", "LinkedIn": "linkedin",
                        "Description": "company_description", "Outreach Angle": "outreach_angle",
                        "Deep Research": "deep_research",
                    }
                    db_cols = [
                        "company", "member_status", "country", "website",
                        "hq_location", "market_segment", "contact_name",
                        "contact_title", "contact_email", "linkedin",
                        "company_description", "outreach_angle", "deep_research",
                    ]

                    conn = sqlite3.connect(DB_PATH)

                    if mode == "replace":
                        conn.execute("DELETE FROM members")

                    inserted = 0
                    skipped = 0
                    for row in reader:
                        values = {}
                        for csv_col, db_col in col_map.items():
                            values[db_col] = row.get(csv_col, "").strip()
                        # Also accept lowercase/db column names directly
                        for col in db_cols:
                            if col in row and col not in col_map.values():
                                values[col] = row[col].strip()

                        if not values.get("company"):
                            skipped += 1
                            continue

                        placeholders = ", ".join("?" for _ in db_cols)
                        col_names = ", ".join(db_cols)
                        vals = [values.get(c, "") for c in db_cols]
                        conn.execute(f"INSERT INTO members ({col_names}) VALUES ({placeholders})", vals)
                        inserted += 1

                    conn.commit()
                    conn.close()
                    self._respond(200, "application/json", json.dumps({
                        "ok": True, "inserted": inserted, "skipped": skipped, "mode": mode
                    }))
                except Exception as e:
                    self._respond(500, "application/json", json.dumps({"error": str(e)}))
            else:
                self._respond(400, "application/json", json.dumps({"error": "expected multipart/form-data"}))
            return
        else:
            self._respond(404, "text/plain", "Not found")

    def do_PUT(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/member":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            payload = json.loads(body)
            mid = payload.get("id")
            if not mid:
                self._respond(400, "application/json", json.dumps({"error": "missing id"}))
                return
            # Allow updating any editable field
            editable_fields = [
                "company", "country", "member_status", "contact_name",
                "contact_title", "contact_email", "tel", "website",
                "linkedin", "company_description", "market_segment",
                "hq_location", "outreach_angle", "deep_research"
            ]
            updates = {}
            for field in editable_fields:
                if field in payload:
                    updates[field] = payload[field]
            if not updates:
                self._respond(400, "application/json", json.dumps({"error": "no fields to update"}))
                return
            conn = sqlite3.connect(DB_PATH)
            set_clause = ", ".join(f"{k} = ?" for k in updates)
            values = list(updates.values()) + [mid]
            conn.execute(f"UPDATE members SET {set_clause} WHERE id = ?", values)
            conn.commit()
            conn.close()
            self._respond(200, "application/json", json.dumps({"ok": True, "updated": list(updates.keys())}))
        else:
            self._respond(404, "text/plain", "Not found")

    def _respond(self, code, content_type, body):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.end_headers()
        self.wfile.write(body.encode() if isinstance(body, str) else body)


# ── Main ────────────────────────────────────────────────────────────────────

def main():
    print("Importing data from CSV...")
    count = import_csv_to_db()
    if count > 0:
        print(f"Imported {count} members.")
    else:
        print("No members imported (CSV might be empty or already processed).")

    print(f"\n  ROW Member OSINT Dashboard running at http://localhost:{PORT}")
    print("  Press Ctrl+C to stop.\n")

    # webbrowser.open(f"http://localhost:{PORT}")
    server = HTTPServer(("127.0.0.1", PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
        server.shutdown()


if __name__ == "__main__":
    main()
