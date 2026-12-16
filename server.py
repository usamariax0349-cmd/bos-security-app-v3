#!/usr/bin/env python3
"""
Brown Owl Security — Guard Management System
Production | Multi-Admin | Roles | Audit Log | v3.0
Run:  py server.py  →  http://localhost:5000
"""

import http.server, json, sqlite3, os, uuid, base64, re, io, csv, hashlib, secrets, math, time, threading, hmac, struct, difflib
import logging, sys
import smtplib
from email.mime.text import MIMEText
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, parse_qs, quote

try:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter
    OPENPYXL_OK = True
except ImportError:
    OPENPYXL_OK = False

try:
    from PIL import Image as PILImage
    PIL_OK = True
except ImportError:
    PIL_OK = False

try:
    from pywebpush import webpush, WebPushException
    from py_vapid import Vapid02
    from py_vapid.utils import b64urlencode
    PYWEBPUSH_OK = True
except ImportError:
    PYWEBPUSH_OK = False

# ─── Structured logging ─────────────────────────────────────────────────────────
# One JSON object per line on stdout — Railway (and any other log collector)
# ingests stdout as-is, so this is the cheapest way to get filterable,
# machine-parseable logs (by level, by path, by status) without standing up
# a separate logging service. Every HTTP request gets one line from
# Handler._handle_request(); operational events (backup, push, email,
# session persistence, escalation) log through this same logger instead of
# print(), so they carry a level and a timestamp instead of just text.
class JsonLogFormatter(logging.Formatter):
    def format(self, record):
        payload = {
            'ts': datetime.fromtimestamp(record.created, timezone.utc).replace(tzinfo=None).isoformat(timespec='milliseconds') + 'Z',
            'level': record.levelname,
            'logger': record.name,
            'message': record.getMessage(),
        }
        extra = getattr(record, 'extra_fields', None)
        if extra:
            payload.update(extra)
        if record.exc_info:
            payload['exception'] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)

logger = logging.getLogger('bos')
logger.setLevel(logging.INFO)
if not logger.handlers:
    _log_handler = logging.StreamHandler(sys.stdout)
    _log_handler.setFormatter(JsonLogFormatter())
    logger.addHandler(_log_handler)
    logger.propagate = False

# ─── Config ───────────────────────────────────────────────────────────────────
PORT         = int(os.environ.get('PORT', 5000))
BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
DATA_DIR     = os.environ.get('DATA_DIR', BASE_DIR)
DB_PATH      = os.path.join(DATA_DIR, 'data', 'security.db')
UPLOADS_PATH = os.path.join(DATA_DIR, 'uploads')
PUBLIC_PATH  = os.environ.get('PUBLIC_PATH', os.path.join(BASE_DIR, 'public'))
COMPANY_NAME = os.environ.get('COMPANY_NAME', 'Brown Owl Security (BOS)')
# Default superadmin — used only on first run when no admins exist
DEFAULT_ADMIN_EMAIL    = os.environ.get('ADMIN_EMAIL',    'usamariax0349@gmail.com')
DEFAULT_ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', 'admin123')
DEFAULT_ADMIN_NAME     = os.environ.get('ADMIN_NAME',     'Super Admin')
APP_URL      = os.environ.get('APP_URL', f'http://localhost:{int(os.environ.get("PORT", 5000))}')

# ─── SMTP (optional — set env vars to enable email notifications) ─────────────
SMTP_HOST = os.environ.get('SMTP_HOST', '')
SMTP_PORT = int(os.environ.get('SMTP_PORT', '587'))
SMTP_USER = os.environ.get('SMTP_USER', '')
SMTP_PASS = os.environ.get('SMTP_PASS', '')
SMTP_FROM = os.environ.get('SMTP_FROM', SMTP_USER)

os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
os.makedirs(UPLOADS_PATH, exist_ok=True)

sessions = {}         # token → {admin_id, role, name, email, created_at, last_seen, ...}
guard_sessions = {}   # token → {guard_id, name, email, created_at, last_seen, ...} — separate privilege domain from admin sessions

# ─── Session expiry ───────────────────────────────────────────────────────────
# Every session used to live in memory forever until an explicit logout or a
# server restart — a leaked token (lost phone, shared computer) stayed valid
# indefinitely. SESSION_IDLE_TIMEOUT expires a session that's gone quiet for a
# day; SESSION_ABSOLUTE_TIMEOUT caps a session at 30 days even if it's in
# constant use, forcing an eventual re-login either way.
SESSION_IDLE_TIMEOUT     = 24 * 3600
SESSION_ABSOLUTE_TIMEOUT = 30 * 86400

def live_session(store, token):
    """Look up `token` in `store` (sessions or guard_sessions), evicting and
    returning None if it's expired, else refreshing last_seen and returning it."""
    s = store.get(token)
    if not s: return None
    now = time.time()
    created  = s.get('created_at', now)
    lastseen = s.get('last_seen', created)
    if now - lastseen > SESSION_IDLE_TIMEOUT or now - created > SESSION_ABSOLUTE_TIMEOUT:
        store.pop(token, None)
        return None
    s['last_seen'] = now
    # Throttled write-through: persisting on every single request would put
    # real, unnecessary load on the DB for a timestamp that barely changes.
    # Once every 5 minutes is often enough that a restart loses at most a
    # few minutes of "how recently was this session active", never enough to
    # evict someone who was genuinely still using it.
    if now - s.get('_persisted_at', 0) > 300:
        persist_session(store, token, s)
    return s

def persist_session(store, token, sess):
    kind = 'guard' if store is guard_sessions else 'admin'
    sess['_persisted_at'] = time.time()
    try:
        db = get_db()
        db.execute('''INSERT INTO sessions_store (token,kind,data,created_at,last_seen)
                      VALUES (?,?,?,?,?)
                      ON CONFLICT(token) DO UPDATE SET data=excluded.data, last_seen=excluded.last_seen''',
                   (token, kind, json.dumps(sess), sess.get('created_at', time.time()), sess.get('last_seen', time.time())))
        db.commit(); db.close()
    except Exception as e:
        logger.error(f'session persist: failed to save {kind} session', extra={'extra_fields': {'event': 'session_persist_save_failed', 'kind': kind, 'error': str(e)}})

def drop_persisted_session(token):
    try:
        db = get_db()
        db.execute('DELETE FROM sessions_store WHERE token=?', (token,))
        db.commit(); db.close()
    except Exception as e:
        logger.error('session persist: failed to drop session', extra={'extra_fields': {'event': 'session_persist_drop_failed', 'error': str(e)}})

def restore_sessions():
    """Reload every not-yet-expired session from disk into the in-memory
    stores on startup — called once, before the server starts accepting
    requests, so a deploy doesn't sign everyone out."""
    try:
        db = get_db()
        rows = db.execute('SELECT token,kind,data,created_at,last_seen FROM sessions_store').fetchall()
        db.close()
    except Exception as e:
        logger.error('session persist: restore failed', extra={'extra_fields': {'event': 'session_persist_restore_failed', 'error': str(e)}}); return
    now = time.time()
    restored_admin = restored_guard = 0
    stale_tokens = []
    for token, kind, data, created_at, last_seen in rows:
        if now - last_seen > SESSION_IDLE_TIMEOUT or now - created_at > SESSION_ABSOLUTE_TIMEOUT:
            stale_tokens.append(token); continue
        try:
            sess = json.loads(data)
        except Exception:
            stale_tokens.append(token); continue
        if kind == 'guard':
            guard_sessions[token] = sess; restored_guard += 1
        else:
            sessions[token] = sess; restored_admin += 1
    if stale_tokens:
        try:
            db = get_db()
            db.executemany('DELETE FROM sessions_store WHERE token=?', [(t,) for t in stale_tokens])
            db.commit(); db.close()
        except Exception as e:
            logger.error('session persist: cleanup failed', extra={'extra_fields': {'event': 'session_persist_cleanup_failed', 'error': str(e)}})
    if restored_admin or restored_guard:
        logger.info(f'sessions: restored {restored_admin} admin/client and {restored_guard} guard session(s) from disk',
                    extra={'extra_fields': {'event': 'sessions_restored', 'restored_admin': restored_admin, 'restored_guard': restored_guard}})

# ─── Login rate limiting ──────────────────────────────────────────────────────
# In-memory and per-IP (via X-Forwarded-For, since Railway's proxy means
# client_address is never the real caller) rather than per-account, so a
# failed-login flood can't be used to lock a real user out of their own
# account. Resets on restart — the goal is slowing down casual/scripted
# brute force, not maintaining a durable ban list.
LOGIN_MAX_ATTEMPTS  = 10
LOGIN_WINDOW_SECONDS = 15 * 60
_login_failures = {}   # ip → [timestamps of recent failed attempts]

_last_failure_sweep = time.time()
FAILURE_SWEEP_INTERVAL = 3600  # prune stale IP entries at most this often

def _prune_stale_login_failures():
    global _last_failure_sweep
    now = time.time()
    if now - _last_failure_sweep < FAILURE_SWEEP_INTERVAL:
        return
    _last_failure_sweep = now
    for ip in [ip for ip, attempts in _login_failures.items()
               if not attempts or now - attempts[-1] > LOGIN_WINDOW_SECONDS]:
        _login_failures.pop(ip, None)

def login_rate_limited(ip):
    _prune_stale_login_failures()
    now = time.time()
    attempts = [t for t in _login_failures.get(ip, []) if now - t < LOGIN_WINDOW_SECONDS]
    _login_failures[ip] = attempts
    return len(attempts) >= LOGIN_MAX_ATTEMPTS

def record_login_failure(ip):
    _login_failures.setdefault(ip, []).append(time.time())

def record_login_success(ip):
    _login_failures.pop(ip, None)

# Same sliding-window shape as the login limiter, for the public (unauthenticated)
# job-application form — a form anyone can reach without an account is the one
# endpoint in this app most exposed to a scripted spam flood.
APPLY_MAX_SUBMISSIONS = 5
APPLY_WINDOW_SECONDS = 3600
_apply_submissions = {}   # ip → [timestamps of recent submissions]

def apply_rate_limited(ip):
    now = time.time()
    attempts = [t for t in _apply_submissions.get(ip, []) if now - t < APPLY_WINDOW_SECONDS]
    _apply_submissions[ip] = attempts
    return len(attempts) >= APPLY_MAX_SUBMISSIONS

def record_apply_submission(ip):
    _apply_submissions.setdefault(ip, []).append(time.time())

# ─── Photo uploads ────────────────────────────────────────────────────────────
ALLOWED_PHOTO_EXTS = {'jpg','jpeg','png','gif','webp'}
MAX_PHOTO_B64_CHARS = 8 * 1024 * 1024  # ~6MB decoded — generous for a phone camera photo

def save_uploaded_photo(data):
    """Validate and write a client-submitted photo_b64/photo_ext pair, returning
    the saved filename (or None if no photo was sent). Raises ValueError with a
    user-facing message on anything invalid.

    The extension is never trusted as-is: unlike /api/logo (which already
    whitelists), the incident/submission/clock-out upload paths used to build
    the write path directly from data['photo_ext'] with no check at all —
    a value like '../../../etc/whatever' would land in the filesystem write
    path unvalidated. There's also no size limit until now, so a large
    repeated payload could fill the disk.
    """
    if not data.get('photo_b64') or not data.get('photo_ext'):
        return None
    ext = str(data['photo_ext']).lower().lstrip('.')
    if ext not in ALLOWED_PHOTO_EXTS:
        raise ValueError('Unsupported photo type')
    if len(data['photo_b64']) > MAX_PHOTO_B64_CHARS:
        raise ValueError('Photo is too large')
    photo = f"{uuid.uuid4()}.{ext}"
    with open(os.path.join(UPLOADS_PATH, photo), 'wb') as f:
        f.write(base64.b64decode(data['photo_b64']))
    return photo

ALLOWED_DOC_EXTS = {'pdf','doc','docx','png','jpg','jpeg','webp'}
MAX_DOC_B64_CHARS = 20 * 1024 * 1024  # ~15MB decoded — generous for a scanned policy PDF

def save_uploaded_document(data):
    """Same validated-write pattern as save_uploaded_photo(), for policy
    documents — a wider extension allowlist (PDF/Word, not just images) and a
    larger size ceiling since these are scanned multi-page documents, not
    phone-camera photos."""
    if not data.get('file_b64') or not data.get('file_ext'):
        return None
    ext = str(data['file_ext']).lower().lstrip('.')
    if ext not in ALLOWED_DOC_EXTS:
        raise ValueError('Unsupported file type — use PDF, Word, or an image')
    if len(data['file_b64']) > MAX_DOC_B64_CHARS:
        raise ValueError('File is too large')
    fname = f"{uuid.uuid4()}.{ext}"
    with open(os.path.join(UPLOADS_PATH, fname), 'wb') as f:
        f.write(base64.b64decode(data['file_b64']))
    return fname

# ─── Database backups ─────────────────────────────────────────────────────────
# Rotating on-volume snapshots via sqlite3's own backup API (atomic and safe
# even if a write is mid-transaction — unlike copying the file bytes directly).
# This alone doesn't protect against total volume loss, since the snapshots
# live on the same volume as the live DB — that's what the superadmin-only
# "Download Backup" endpoint further down is for, so a copy can be pulled
# off-Railway too.
BACKUPS_PATH = os.path.join(DATA_DIR, 'data', 'backups')
os.makedirs(BACKUPS_PATH, exist_ok=True)
BACKUP_INTERVAL_SECONDS = 12 * 3600
BACKUP_KEEP = 14

# ─── Data retention (Privacy Act 1988 APP 11.2) ────────────────────────────────
# 7 years matches the Fair Work Act 2009 (Cth) s535 record-keeping requirement
# for employee pay/hours/leave records — the actual law that determines how
# long this data must be kept, so it's also the earliest point APP 11.2 lets
# it be de-identified once a guard is no longer active. This constant is the
# single source of truth for that threshold.
RETENTION_YEARS = 7

def run_db_backup():
    stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    dest = os.path.join(BACKUPS_PATH, f'security_{stamp}.db')
    src = sqlite3.connect(DB_PATH)
    dst = sqlite3.connect(dest)
    try:
        src.backup(dst)
    finally:
        dst.close(); src.close()
    kept = sorted(f for f in os.listdir(BACKUPS_PATH) if f.startswith('security_') and f.endswith('.db'))
    for stale in kept[:-BACKUP_KEEP]:
        try: os.remove(os.path.join(BACKUPS_PATH, stale))
        except OSError: pass
    return dest

def _backup_loop():
    while True:
        time.sleep(BACKUP_INTERVAL_SECONDS)
        try: run_db_backup()
        except Exception as e: logger.error('backup: snapshot failed', extra={'extra_fields': {'event': 'backup_failed', 'error': str(e)}})

# ─── Password Hashing ─────────────────────────────────────────────────────────
def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), 100_000)
    return h.hex(), salt

def verify_password(password, stored_hash, salt):
    h, _ = hash_password(password, salt)
    return h == stored_hash

# ─── TOTP two-factor auth (RFC 6238) — stdlib only, no dependency ──────────────
def totp_new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii').rstrip('=')

def totp_code(secret, for_time=None, step=30, digits=6):
    if for_time is None: for_time = time.time()
    padded = secret.upper() + '=' * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded)
    counter = int(for_time // step)
    msg = struct.pack('>Q', counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    offset = h[-1] & 0x0f
    truncated = (struct.unpack('>I', h[offset:offset + 4])[0] & 0x7fffffff) % (10 ** digits)
    return str(truncated).zfill(digits)

def totp_verify(secret, code, window=1, step=30, digits=6):
    """Accepts a code from one step before/after now, so a slightly-off phone
    clock or the seconds it takes to type the code doesn't fail a real login."""
    code = (code or '').strip()
    if not re.fullmatch(r'\d{6}', code): return False
    now = time.time()
    for w in range(-window, window + 1):
        if hmac.compare_digest(totp_code(secret, now + w * step, step, digits), code):
            return True
    return False

def generate_backup_codes(n=8):
    """Returns (plaintext_codes, stored_records) — plaintext is shown to the
    admin exactly once and never persisted; stored_records holds only the
    hash+salt (same pbkdf2 scheme as account passwords) so a leaked DB can't
    be used to log in with them."""
    plaintext, stored = [], []
    for _ in range(n):
        code = f"{secrets.token_hex(3)}-{secrets.token_hex(3)}"
        h, salt = hash_password(code)
        plaintext.append(code)
        stored.append({'hash': h, 'salt': salt, 'used': False})
    return plaintext, stored

# ─── Geolocation ──────────────────────────────────────────────────────────────
def haversine_m(lat1, lng1, lat2, lng2):
    """Great-circle distance between two points in metres."""
    R = 6371000
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lng2 - lng1)
    a = math.sin(dp/2)**2 + math.cos(p1)*math.cos(p2)*math.sin(dl/2)**2
    return 2 * R * math.asin(math.sqrt(a))

# ─── Shift scheduling / live status ──────────────────────────────────────────
CLOCK_IN_GRACE_MINUTES = 30

def shift_status(row, now=None):
    """Computed live status for a scheduled shift — never stored, always derived."""
    now = now or datetime.now()
    if row.get('cancelled'):
        return 'cancelled'
    if row.get('clock_out_at'):
        return 'completed'
    if row.get('clock_in_at'):
        return 'in_progress'
    try:
        start_dt = datetime.strptime(f"{row['shift_date']} {row['start_time']}", '%Y-%m-%d %H:%M')
    except ValueError:
        return 'scheduled'
    if now > start_dt + timedelta(minutes=CLOCK_IN_GRACE_MINUTES):
        return 'missed'
    return 'scheduled'

def with_shift_status(rows):
    now = datetime.now()
    for r in rows:
        r['status'] = shift_status(r, now)
    return rows

# ─── Email ────────────────────────────────────────────────────────────────────
def send_email(to_email, subject, body_text):
    """Send a plain-text email via SMTP. Silently skips if SMTP is not configured."""
    if not SMTP_HOST or not SMTP_USER:
        logger.info('email: SMTP not configured — skipping notification', extra={'extra_fields': {'event': 'email_skipped_no_smtp', 'to': to_email}})
        return False
    try:
        msg = MIMEText(body_text, 'plain')
        msg['Subject'] = subject
        msg['From']    = SMTP_FROM
        msg['To']      = to_email
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
            server.ehlo()
            server.starttls()
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)
        logger.info(f"email: sent '{subject}'", extra={'extra_fields': {'event': 'email_sent', 'to': to_email, 'subject': subject}})
        return True
    except Exception as e:
        logger.error(f'email: failed to send to {to_email}', extra={'extra_fields': {'event': 'email_send_failed', 'to': to_email, 'error': str(e)}})
        return False

# ─── Web Push ─────────────────────────────────────────────────────────────────
# So a guard finds out about a new message or a new shift without having to
# open the app and poll for it. VAPID keys are generated once (see init_db)
# and kept in the DB rather than requiring an env var, so this works with no
# setup step and survives restarts/redeploys like everything else here.
def generate_vapid_keypair():
    v = Vapid02(); v.generate_keys()
    priv = v.private_key.private_numbers().private_value.to_bytes(32, 'big')
    pub_n = v.public_key.public_numbers()
    pub = b'\x04' + pub_n.x.to_bytes(32, 'big') + pub_n.y.to_bytes(32, 'big')
    return b64urlencode(priv), b64urlencode(pub)

def get_vapid_keys():
    db = get_db()
    row = R(db.execute('SELECT private_key, public_key FROM push_config WHERE id=1').fetchone())
    db.close()
    return (row['private_key'], row['public_key']) if row else (None, None)

def send_push(guard_id, title, body, url='/'):
    """Best-effort — a push failure must never break whatever triggered it
    (sending a message, publishing a shift). Prunes subscriptions the push
    service reports as gone (410/404) so they stop being retried forever."""
    if not PYWEBPUSH_OK:
        return
    priv_key, _ = get_vapid_keys()
    if not priv_key:
        return
    db = get_db()
    subs = RL(db.execute('SELECT * FROM push_subscriptions WHERE guard_id=?', (guard_id,)).fetchall())
    if not subs:
        db.close(); return
    payload = json.dumps({'title': title, 'body': body, 'url': url})
    for sub in subs:
        try:
            webpush(
                subscription_info={'endpoint': sub['endpoint'],
                                    'keys': {'p256dh': sub['p256dh'], 'auth': sub['auth']}},
                data=payload, vapid_private_key=priv_key,
                vapid_claims={'sub': f'mailto:{DEFAULT_ADMIN_EMAIL}'})
        except WebPushException as e:
            status = getattr(e.response, 'status_code', None)
            if status in (404, 410):
                db.execute('DELETE FROM push_subscriptions WHERE id=?', (sub['id'],))
            else:
                logger.error(f'push: failed for guard {guard_id}', extra={'extra_fields': {'event': 'push_failed', 'guard_id': guard_id, 'status': status, 'error': str(e)}})
        except Exception as e:
            logger.error(f'push: unexpected error for guard {guard_id}', extra={'extra_fields': {'event': 'push_error', 'guard_id': guard_id, 'error': str(e)}})
    db.commit(); db.close()

QUERY_STATUS_LABELS = {
    'open': 'Awaiting Review', 'in_progress': 'In Progress', 'resolved': 'Solved',
    'noted': 'Noted', 'rejected': 'Rejected',
}

TICKET_CATEGORIES = {
    'roster': 'Roster / Schedule Inquiry', 'pay': 'Pay Issue', 'timesheet': 'Timesheet Issue',
    'job_apply': 'Job Application / Vacancy', 'shift_swap': 'Shift Swap Request',
    'equipment': 'Uniform / Equipment', 'leave': 'Leave / Availability', 'other': 'Something Else',
}

# The guard support bot's knowledge base — one flat list of (section, key,
# label) so the admin screen can render grouped fields without a fixed
# schema per field. Every key here gets seeded with an empty value on first
# run, so GET /api/bot/knowledge-base always returns the full field list
# (populated or not) rather than only whatever's been filled in.
BOT_KB_FIELDS = [
    ('Contacts', 'contact_office_phone', 'Office phone / hours'),
    ('Contacts', 'contact_payroll_email', 'Payroll email'),
    ('Contacts', 'contact_roster_email', 'Roster / allocations contact'),
    ('Contacts', 'contact_afterhours_phone', 'After-hours / urgent number'),
    ('Contacts', 'contact_incident_email', 'Incident reporting email or form'),
    ('Pay', 'pay_cycle_cutoff', 'Pay cycle and cut-off'),
    ('Pay', 'pay_payment_day', 'Payment day'),
    ('Pay', 'pay_payslip_access', 'Payslip access'),
    ('Pay', 'pay_rate_table', 'Rate table by classification and day type'),
    ('Pay', 'pay_allowances', 'Allowance list and amounts'),
    ('Pay', 'pay_super_fund', 'Super fund default and contribution rate'),
    ('Roster', 'roster_system', 'Roster system / app and how guards log in'),
    ('Roster', 'roster_timesheet_approval', 'Timesheet approval process'),
    ('Roster', 'roster_leave_notice', 'Leave request notice period'),
    ('Roster', 'roster_sick_callin', 'Sick call-in procedure and minimum notice'),
    ('Roster', 'roster_swap_rules', 'Shift swap rules'),
    ('Shift offers', 'offers_channel', 'How offers are sent (SMS / app / portal)'),
    ('Shift offers', 'offers_expiry', 'How long an offer stays open'),
    ('Shift offers', 'offers_cancellation_notice', 'Cancellation notice expected from guards'),
    ('Compliance', 'compliance_licence_classes', 'Licence classes Brown Owl engages'),
    ('Compliance', 'compliance_tickets_required', 'Tickets required per work type'),
    ('Compliance', 'compliance_uniform_standard', 'Uniform standard per site type'),
    ('Compliance', 'compliance_incident_procedure', 'Incident reporting procedure and timeframe'),
]

def notify_guard_status_change(guard, new_status):
    """Email the guard when an ADMIN action changes their query status.
    Deliberately never called from the guard's own message-send path —
    they already know about the 'open'/'noted' transitions they just
    triggered themselves (sending a message, or an instant FAQ reply)."""
    if not guard.get('email'):
        return
    label = QUERY_STATUS_LABELS.get(new_status, new_status)
    body = (f"Hi {guard['name']},\n\nThe status of your message to {COMPANY_NAME} has been "
            f"updated to: {label}\n\nView the conversation in the Guard Portal: {APP_URL}\n\n— {COMPANY_NAME}")
    send_email(guard['email'], f'{COMPANY_NAME}: Your query is now {label}', body)

# ─── Guard Star Rating System (admin-only) ────────────────────────────────────
# Every category is scored in half-stars, stored internally as 0-10 "half
# steps" (0 = 0 stars, 10 = 5 stars) so arithmetic stays in integers.
#
# 'auto' categories are computed live from real shift/compliance/availability
# data every time a rating is requested — nothing is cached, so a late
# clock-in this morning is reflected the moment someone looks. 'manual'
# categories have no data source anywhere in this app (uniform checks,
# client feedback, paperwork quality, conduct, versatility) — an admin logs
# a dated, sourced observation via guard_rating_notes, and the most recent
# one inside the rating window IS the category's score. No entry in the
# window means "not assessable": it is excluded from the weighted average
# (never scored as a 0, per the "never rate on undocumented information"
# rule) and surfaced back as thin data instead.
#
# This system only ever produces a rating and suggested talking points for a
# human to read — nothing here writes to a guard's roster status, hours, or
# employment. Rendering the rating and taking action on it are deliberately
# two separate steps performed by two separate people.
RATING_WINDOW_DAYS = 90
RATING_MIN_SHIFTS = 10             # fewer than this and no rating is produced at all
RATING_ON_TIME_GRACE_MINUTES = 5   # arrival within this many minutes of start counts as on time

RATING_CATEGORIES = [
    # (key, label, weight, kind)
    ('punctuality',  'Punctuality',                   0.18, 'auto'),
    ('attendance',   'Attendance & reliability',       0.17, 'auto'),
    ('uniform',      'Uniform & presentation',         0.12, 'manual'),
    ('service',      'Customer & client service',      0.12, 'manual'),
    ('availability', 'Availability & responsiveness',  0.11, 'auto'),
    ('compliance',   'Compliance & licensing',         0.10, 'auto'),
    ('paperwork',    'Paperwork & reporting',          0.08, 'manual'),
    ('conduct',      'Conduct under pressure',         0.07, 'manual'),
    ('versatility',  'Versatility & initiative',       0.05, 'manual'),
]
RATING_CATEGORY_LABELS = {k: lbl for k, lbl, _, _ in RATING_CATEGORIES}
RATING_MANUAL_CATEGORIES = [k for k, _, _, kind in RATING_CATEGORIES if kind == 'manual']

# A pseudo-category, stored in the same guard_rating_notes table/history as
# the real 9 but deliberately excluded from RATING_CATEGORIES (and so from
# the weighted-average loop): a dated, sourced note here overrides the
# OVERALL rating/tier directly, including for a guard below
# RATING_MIN_SHIFTS. Everything else about it — most-recent-in-window wins,
# ages out after the window, system value kept alongside — matches the
# per-category override behaviour on purpose.
RATING_OVERALL_KEY = 'overall'
RATING_NOTE_LABELS = {**RATING_CATEGORY_LABELS, RATING_OVERALL_KEY: 'Overall rating (manual override)'}

RATING_TIER5_QUESTIONS = [
    'Has something changed in their circumstances?',
    'Are the shifts they’re offered actually matching their stated availability?',
    'Is the problem concentrated at one site, one shift type, one time of day?',
    'Is there a transport, licensing, uniform-cost or training barrier that’s fixable?',
    'Have they raised something with the office that hasn’t been actioned?',
]

def stars_label(half_steps):
    """Render a 0-10 half-step score as a fixed-width 5-glyph star string."""
    if half_steps is None: return '—'
    half_steps = max(0, min(10, half_steps))
    full = half_steps // 2
    half = half_steps % 2
    return '★'*full + ('½' if half else '') + '☆'*(5 - full - (1 if half else 0))

def rating_tier(overall_half_steps):
    if overall_half_steps is None: return 'Unrated'
    if overall_half_steps >= 9: return 'Tier 1 — Lead'
    if overall_half_steps >= 7: return 'Tier 2 — Established'
    if overall_half_steps >= 6: return 'Tier 3 — Solid'
    if overall_half_steps >= 4: return 'Tier 4 — Developing'
    return 'Tier 5 — Review'

def _round_half_steps(x):
    return max(0, min(10, int(x + 0.5)))

def compute_guard_rating(db, guard_id, as_of=None):
    """Compute a guard's star rating from real shift/compliance/availability
    data plus any manually-logged observations, over a rolling
    RATING_WINDOW_DAYS window. Returns {'unrated': True, ...} if the guard
    hasn't worked RATING_MIN_SHIFTS shifts yet — the sample is too small to
    mean anything, and one bad early week shouldn't follow a guard around."""
    as_of = as_of or datetime.now()
    guard = R(db.execute('SELECT * FROM guards WHERE id=?', (guard_id,)).fetchone())
    if not guard: return None

    all_time_completed = db.execute(
        'SELECT COUNT(*) FROM shifts WHERE guard_id=? AND cancelled=0 AND clock_out_at IS NOT NULL',
        (guard_id,)).fetchone()[0]
    # Below the shift threshold the OVERALL rating/tier is suppressed further
    # down (too small a sample to mean anything) — but categories are still
    # computed and returned, because the manual categories (uniform, service,
    # paperwork, conduct, versatility) have nothing to do with shift count at
    # all. An admin needs to be able to log a dated observation about a
    # brand-new guard from day one; that history is then already in place by
    # the time the guard clears the threshold and gets a real overall rating.
    below_min_shifts = all_time_completed < RATING_MIN_SHIFTS

    leave_rows = RL(db.execute(
        'SELECT start_date,end_date FROM guard_leave WHERE guard_id=?', (guard_id,)).fetchall())
    def on_leave(d):
        return any(lv['start_date'] <= d <= lv['end_date'] for lv in leave_rows)

    comp_rows = RL(db.execute('''
        SELECT ci.name, gc.expiry_date FROM guard_compliance gc
        JOIN compliance_items ci ON ci.id=gc.item_id
        WHERE gc.guard_id=? AND gc.expiry_date IS NOT NULL AND gc.expiry_date != ''
    ''', (guard_id,)).fetchall())

    def score_window(window_start, window_end):
        """Score every auto + manual category for one date window. Returns
        (categories dict, overall half-steps or None, list of thin-data labels)."""
        shifts = RL(db.execute('''
            SELECT sh.*, s.name as site_name FROM shifts sh JOIN sites s ON s.id=sh.site_id
            WHERE sh.guard_id=? AND sh.shift_date>=? AND sh.shift_date<=?
        ''', (guard_id, window_start.strftime('%Y-%m-%d'), window_end.strftime('%Y-%m-%d'))).fetchall())
        shifts = [s for s in shifts if not on_leave(s['shift_date'])]
        for s in shifts: s['_status'] = shift_status(s, now=as_of)
        eligible = [s for s in shifts if s['_status'] in ('completed', 'missed')]
        cats = {}

        # Punctuality — % of clocked-in shifts where clock-in was within the
        # on-time grace of the scheduled start.
        with_clockin = [s for s in eligible if s['_status'] == 'completed' and s.get('clock_in_at')]
        if with_clockin:
            on_time = 0; late_by_site = {}
            for s in with_clockin:
                try:
                    start_dt = datetime.strptime(f"{s['shift_date']} {s['start_time']}", '%Y-%m-%d %H:%M')
                    actual = datetime.fromisoformat(s['clock_in_at'])
                except ValueError:
                    continue
                if (actual - start_dt).total_seconds() / 60 <= RATING_ON_TIME_GRACE_MINUTES:
                    on_time += 1
                else:
                    late_by_site[s['site_name']] = late_by_site.get(s['site_name'], 0) + 1
            rate = on_time / len(with_clockin)
            if rate >= 1.0: stars = 10
            elif rate >= 0.98: stars = 8
            elif rate >= 0.93: stars = 6
            elif rate >= 0.85: stars = 4
            else: stars = 2
            flag = None
            total_late = sum(late_by_site.values())
            if total_late >= 2 and len(late_by_site) == 1:
                flag = (f"All lateness this window was at {next(iter(late_by_site))} — check transport/roster "
                        f"fit before treating this as a reliability issue.")
            cats['punctuality'] = {'stars': stars, 'detail': f'{on_time}/{len(with_clockin)} shifts on time ({rate*100:.0f}%)',
                                    'confidence': 'high', 'flag': flag}
        else:
            cats['punctuality'] = None

        # Attendance & reliability — completed vs. no-show ('missed') among
        # eligible shifts. Cancelled shifts and leave-covered dates are
        # excluded entirely: this app doesn't record who cancelled a shift or
        # why, so there's no documented basis to count one against a guard.
        if eligible:
            completed = [s for s in eligible if s['_status'] == 'completed']
            missed = [s for s in eligible if s['_status'] == 'missed']
            rate = len(completed) / len(eligible)
            if missed:
                stars = 4  # a no-show caps this category at ★★☆☆☆ for the window
                detail = f"{len(completed)}/{len(eligible)} completed. {len(missed)} no-show(s) this window"
            elif rate >= 1.0: stars, detail = 10, f'{len(completed)}/{len(eligible)} completed (100%)'
            elif rate >= 0.97: stars, detail = 8, f'{len(completed)}/{len(eligible)} completed ({rate*100:.0f}%)'
            elif rate >= 0.92: stars, detail = 6, f'{len(completed)}/{len(eligible)} completed ({rate*100:.0f}%)'
            elif rate >= 0.85: stars, detail = 4, f'{len(completed)}/{len(eligible)} completed ({rate*100:.0f}%)'
            else: stars, detail = 2, f'{len(completed)}/{len(eligible)} completed ({rate*100:.0f}%)'
            missed_sites = {}
            for s in missed: missed_sites[s['site_name']] = missed_sites.get(s['site_name'], 0) + 1
            flag = None
            if missed and len(missed_sites) == 1:
                flag = (f"All no-shows this window were at {next(iter(missed_sites))} — check whether this is a "
                        f"scheduling/transport problem before treating it as a reliability issue.")
            cats['attendance'] = {'stars': stars, 'detail': detail, 'confidence': 'high', 'flag': flag}
        else:
            cats['attendance'] = None

        # Compliance & licensing — snapshot of current expiry dates. An
        # expired licence or ticket is a hard stop, not a scored deduction.
        expiries = []
        if not guard.get('no_license_required') and guard.get('license_expiry'):
            expiries.append(('Security licence', guard['license_expiry']))
        expiries += [(r['name'], r['expiry_date']) for r in comp_rows]
        today_str = as_of.strftime('%Y-%m-%d')
        expired = [(n, d) for n, d in expiries if d < today_str]
        if expired:
            cats['compliance'] = {'stars': 0, 'detail': f"EXPIRED: {', '.join(n for n, _ in expired)}",
                                   'confidence': 'high', 'blocking': True,
                                   'flag': 'Guard cannot be rostered until this is renewed.'}
        elif expiries:
            name, date_ = min(expiries, key=lambda x: x[1])
            days_out = (datetime.strptime(date_, '%Y-%m-%d') - as_of).days
            if days_out <= 30: stars, detail = 4, f'{name} expires in {days_out}d — no renewal lodged'
            elif days_out <= 90: stars, detail = 6, f'{name} expires in {days_out}d'
            else: stars, detail = 8, f'All current, next expiry ({name}) in {days_out}d'
            cats['compliance'] = {'stars': stars, 'detail': detail, 'confidence': 'high',
                                   'flag': 'Expiring inside 30 days' if days_out <= 30 else None}
        else:
            cats['compliance'] = {'stars': 8, 'detail': 'Nothing on file with an expiry date to track',
                                   'confidence': 'low', 'flag': None}

        # Availability & responsiveness — this app assigns shifts directly
        # rather than offering-and-tracking-acceptance, so offer response
        # time can't be measured. Rated on how current the guard's own
        # availability calendar is instead, and always flagged as thin data.
        conf_at = guard.get('availability_confirmed_at')
        days_stale = None
        if conf_at:
            try: days_stale = (as_of - datetime.fromisoformat(conf_at)).days
            except ValueError: days_stale = None
        if days_stale is None:
            cats['availability'] = {'stars': 2, 'detail': 'Availability never confirmed',
                                     'confidence': 'low', 'flag': None}
        else:
            if days_stale <= 14: stars = 10
            elif days_stale <= 30: stars = 8
            elif days_stale <= 60: stars = 6
            elif days_stale <= 90: stars = 4
            else: stars = 2
            cats['availability'] = {
                'stars': stars, 'detail': f'Availability last confirmed {days_stale}d ago', 'confidence': 'low',
                'flag': 'Shift-offer response time isn’t tracked by this system — rated on availability-calendar freshness only.'}

        # Manual categories have no auto value at all — the most recent
        # dated/sourced entry inside the window IS the score. Auto categories
        # can also be overridden the same way: an admin's note takes
        # precedence over the computed value when one exists in-window, but
        # the system's own computed detail is kept alongside it (system_*)
        # so the override never hides what the raw data actually showed.
        # Like everything else here, an override ages out after the window
        # passes rather than sticking around forever unreviewed.
        for key, label, weight, kind in RATING_CATEGORIES:
            row = R(db.execute('''
                SELECT * FROM guard_rating_notes WHERE guard_id=? AND category=?
                  AND entry_date>=? AND entry_date<=? ORDER BY entry_date DESC, created_at DESC LIMIT 1
            ''', (guard_id, key, window_start.strftime('%Y-%m-%d'), window_end.strftime('%Y-%m-%d'))).fetchone())
            if row:
                auto_cat = cats.get(key)
                cats[key] = {'stars': row['stars'], 'detail': row['note'], 'source': row.get('source') or '',
                             'entry_date': row['entry_date'], 'confidence': 'override' if auto_cat else 'documented',
                             'flag': None, 'overridden': bool(auto_cat),
                             'system_stars': auto_cat['stars'] if auto_cat else None,
                             'system_detail': auto_cat['detail'] if auto_cat else None}
            elif kind == 'manual':
                cats[key] = None

        total_weight = 0.0; weighted_sum = 0.0; thin = []
        for key, label, weight, kind in RATING_CATEGORIES:
            cat = cats.get(key)
            if cat is None:
                thin.append(label); continue
            total_weight += weight; weighted_sum += weight * cat['stars']
        overall = _round_half_steps(weighted_sum / total_weight) if total_weight > 0 else None
        return cats, overall, thin, len(eligible)

    window_end = as_of
    window_start = window_end - timedelta(days=RATING_WINDOW_DAYS)
    prev_end = window_start
    prev_start = prev_end - timedelta(days=RATING_WINDOW_DAYS)

    categories, overall, thin, shifts_in_window = score_window(window_start, window_end)
    _, prev_overall, _, _ = score_window(prev_start, prev_end)

    trend = 'flat'; trend_delta = 0
    if overall is not None and prev_overall is not None:
        trend_delta = overall - prev_overall
        trend = 'up' if trend_delta > 0 else ('down' if trend_delta < 0 else 'flat')

    blocking = bool(categories.get('compliance') and categories['compliance'].get('blocking'))
    # "Critical" = a genuinely serious category (★☆☆☆☆ or below) other than an
    # already-blocking compliance issue, which gets its own dedicated line.
    critical = [k for k, c in categories.items() if c and c['stars'] <= 2 and not c.get('blocking')]

    strengths = [f"{RATING_CATEGORY_LABELS[k]}: {c['detail']}" for k, c in categories.items() if c and c['stars'] >= 9]
    watch = []; seen_flags = set()
    for k, c in categories.items():
        if not c: continue
        if c.get('blocking'):
            watch.append(f"{RATING_CATEGORY_LABELS[k]}: {c['detail']} — {c['flag']}")
            seen_flags.add(c['flag'])
        elif c['stars'] <= 2:
            watch.append(f"{RATING_CATEGORY_LABELS[k]}: {c['detail']}")
        if c.get('flag') and c['flag'] not in seen_flags:
            watch.append(c['flag']); seen_flags.add(c['flag'])
    if thin: watch.append('Thin data — no documented observation this window for: ' + ', '.join(thin))

    suggested_actions = []
    if blocking: suggested_actions.append(f"Chase renewal: {categories['compliance']['detail']}")
    if thin: suggested_actions.append(f"Log a dated, sourced observation next time something happens for: {', '.join(thin)}")
    if critical: suggested_actions.append('Discuss with the guard — see Watch above: ' +
                                           ', '.join(RATING_CATEGORY_LABELS[k] for k in critical))
    if not suggested_actions: suggested_actions.append('No action needed — keep at current allocation level.')

    # Below RATING_MIN_SHIFTS, suppress the overall number/tier/trend
    # entirely regardless of what individual categories computed — a single
    # manual observation on a guard with zero shifts must never produce a
    # misleading "5.0 stars, Tier 1" from a sample of one.
    if below_min_shifts:
        overall = None; prev_overall = None; trend = 'flat'; trend_delta = 0
    tier = 'Unrated' if below_min_shifts else rating_tier(overall)
    system_overall, system_tier = overall, tier

    # An admin can override the OVERALL rating directly — the one gap the
    # per-category overrides above can't reach, since every one of them still
    # feeds a weighted average that gets suppressed to None below the shift
    # minimum. A dated, sourced note under RATING_OVERALL_KEY bypasses that
    # suppression entirely (an admin may have a documented reason to rate a
    # guard before they clear the sample-size threshold), the same
    # most-recent-in-window-wins rule as every other override, and the
    # system-computed value is always kept alongside so the override never
    # hides what the raw data actually showed.
    overall_override = R(db.execute('''
        SELECT * FROM guard_rating_notes WHERE guard_id=? AND category=?
          AND entry_date>=? AND entry_date<=? ORDER BY entry_date DESC, created_at DESC LIMIT 1
    ''', (guard_id, RATING_OVERALL_KEY, window_start.strftime('%Y-%m-%d'), window_end.strftime('%Y-%m-%d'))).fetchone())
    if overall_override:
        overall = overall_override['stars']
        tier = rating_tier(overall)
    unrated = below_min_shifts and not overall_override
    tier5_plan = RATING_TIER5_QUESTIONS if tier == 'Tier 5 — Review' else None

    return {
        'guard_id': guard_id, 'name': guard['name'], 'unrated': unrated,
        'all_time_completed': all_time_completed, 'min_shifts': RATING_MIN_SHIFTS,
        'overall': overall, 'overall_label': stars_label(overall), 'overall_decimal': round(overall/2, 1) if overall is not None else None,
        'tier': tier, 'trend': trend, 'trend_delta': trend_delta, 'prev_overall': prev_overall,
        'overall_overridden': bool(overall_override),
        'overall_override_id': overall_override['id'] if overall_override else None,
        'overall_override_note': overall_override['note'] if overall_override else None,
        'overall_override_source': overall_override['source'] if overall_override else None,
        'overall_override_date': overall_override['entry_date'] if overall_override else None,
        'system_overall': system_overall, 'system_overall_label': stars_label(system_overall), 'system_tier': system_tier,
        'window_days': RATING_WINDOW_DAYS,
        'shifts_in_window': shifts_in_window,
        'categories': [
            {'key': k, 'label': lbl, 'weight': weight,
             'stars': (categories.get(k) or {}).get('stars'),
             'stars_label': stars_label((categories.get(k) or {}).get('stars')),
             'detail': (categories.get(k) or {}).get('detail'),
             'confidence': (categories.get(k) or {}).get('confidence'),
             'flag': (categories.get(k) or {}).get('flag'),
             'source': (categories.get(k) or {}).get('source'),
             'entry_date': (categories.get(k) or {}).get('entry_date'),
             'overridden': bool((categories.get(k) or {}).get('overridden')),
             'system_stars': (categories.get(k) or {}).get('system_stars'),
             'system_stars_label': stars_label((categories.get(k) or {}).get('system_stars')),
             'system_detail': (categories.get(k) or {}).get('system_detail'),
             'kind': kind,
             'assessable': categories.get(k) is not None}
            for k, lbl, weight, kind in RATING_CATEGORIES
        ],
        'blocking': bool(blocking),
        'strengths': strengths,
        'watch': watch,
        'suggested_actions': suggested_actions,
        'thin_data': thin,
        'tier5_plan': tier5_plan,
    }

# ─── Database ─────────────────────────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript('''
        CREATE TABLE IF NOT EXISTS admins (
            id           TEXT PRIMARY KEY,
            name         TEXT NOT NULL,
            email        TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            salt         TEXT NOT NULL,
            role                 TEXT DEFAULT 'manager',
            active               INTEGER DEFAULT 1,
            must_change_password INTEGER DEFAULT 0,
            last_login           TEXT,
            created_at           TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE UNIQUE INDEX IF NOT EXISTS admins_email ON admins(email);

        CREATE TABLE IF NOT EXISTS guards (
            id             TEXT PRIMARY KEY,
            name           TEXT NOT NULL,
            license_number TEXT,
            base_rate      REAL DEFAULT 0,
            phone          TEXT,
            email          TEXT,
            notes          TEXT,
            active         INTEGER DEFAULT 1,
            created_at     TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS sites (
            id            TEXT PRIMARY KEY,
            name          TEXT NOT NULL,
            client_name   TEXT NOT NULL,
            address       TEXT,
            default_rate  REAL DEFAULT 0,
            contact_name  TEXT,
            contact_phone TEXT,
            active        INTEGER DEFAULT 1,
            created_at    TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS rates (
            guard_id TEXT,
            site_id  TEXT,
            rate     REAL NOT NULL,
            PRIMARY KEY (guard_id, site_id)
        );

        CREATE TABLE IF NOT EXISTS submissions (
            id             TEXT PRIMARY KEY,
            guard_id       TEXT NOT NULL,
            site_id        TEXT NOT NULL,
            shift_date     TEXT NOT NULL,
            start_time     TEXT NOT NULL,
            end_time       TEXT NOT NULL,
            total_hours    REAL NOT NULL,
            notes          TEXT,
            photo_filename TEXT,
            status         TEXT DEFAULT 'pending',
            admin_note     TEXT,
            reviewed_by    TEXT,
            submitted_at   TEXT DEFAULT CURRENT_TIMESTAMP,
            reviewed_at    TEXT
        );

        CREATE TABLE IF NOT EXISTS reminders (
            id         TEXT PRIMARY KEY,
            guard_id   TEXT NOT NULL,
            message    TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            seen_at    TEXT
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id         TEXT PRIMARY KEY,
            admin_id   TEXT,
            admin_name TEXT,
            action     TEXT NOT NULL,
            details    TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        -- Sessions live in the `sessions`/`guard_sessions` in-memory dicts for
        -- speed (a DB round-trip on every request would be wasteful), but are
        -- mirrored here so a deploy or crash doesn't silently sign every admin,
        -- client and guard out at once — restore_sessions() reloads whatever
        -- hasn't expired back into memory on startup.
        CREATE TABLE IF NOT EXISTS sessions_store (
            token      TEXT PRIMARY KEY,
            kind       TEXT NOT NULL,
            data       TEXT NOT NULL,
            created_at REAL NOT NULL,
            last_seen  REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS checkpoints (
            id         TEXT PRIMARY KEY,
            site_id    TEXT NOT NULL,
            name       TEXT NOT NULL,
            lat        REAL NOT NULL,
            lng        REAL NOT NULL,
            radius_m   INTEGER DEFAULT 40,
            sort_order INTEGER DEFAULT 0,
            active     INTEGER DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS checkpoint_scans (
            id              TEXT PRIMARY KEY,
            checkpoint_id   TEXT NOT NULL,
            checkpoint_name TEXT,
            guard_id        TEXT NOT NULL,
            site_id         TEXT NOT NULL,
            lat             REAL,
            lng             REAL,
            distance_m      REAL,
            scanned_at      TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS incidents (
            id             TEXT PRIMARY KEY,
            guard_id       TEXT NOT NULL,
            site_id        TEXT NOT NULL,
            type           TEXT NOT NULL,
            description    TEXT,
            photo_filename TEXT,
            lat            REAL,
            lng            REAL,
            status         TEXT DEFAULT 'open',
            admin_note     TEXT,
            reviewed_by    TEXT,
            occurred_at    TEXT DEFAULT CURRENT_TIMESTAMP,
            reviewed_at    TEXT
        );

        -- A guard-triggered emergency alert — deliberately separate from the
        -- regular incidents table (which admin reviews whenever they next
        -- check the Incidents tab). This needs to interrupt an admin
        -- immediately regardless of what they're doing, so it drives its own
        -- persistent banner across the whole admin UI until resolved.
        CREATE TABLE IF NOT EXISTS panic_alerts (
            id            TEXT PRIMARY KEY,
            guard_id      TEXT NOT NULL,
            lat           REAL,
            lng           REAL,
            status        TEXT DEFAULT 'active',
            resolved_by   TEXT,
            resolved_at   TEXT,
            resolved_note TEXT DEFAULT '',
            created_at    TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS client_sites (
            admin_id TEXT NOT NULL,
            site_id  TEXT NOT NULL,
            PRIMARY KEY (admin_id, site_id)
        );

        CREATE TABLE IF NOT EXISTS shifts (
            id                  TEXT PRIMARY KEY,
            guard_id            TEXT NOT NULL,
            site_id             TEXT NOT NULL,
            shift_date          TEXT NOT NULL,
            start_time          TEXT NOT NULL,
            end_time            TEXT NOT NULL,
            position            TEXT DEFAULT '',
            notes               TEXT DEFAULT '',
            clock_in_at         TEXT,
            clock_in_lat        REAL,
            clock_in_lng        REAL,
            clock_in_verified   INTEGER DEFAULT 0,
            clock_out_at        TEXT,
            clock_out_lat       REAL,
            clock_out_lng       REAL,
            clock_out_verified  INTEGER DEFAULT 0,
            submission_id       TEXT,
            cancelled           INTEGER DEFAULT 0,
            created_by          TEXT,
            created_at          TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS guard_site_prefs (
            guard_id TEXT NOT NULL,
            site_id  TEXT NOT NULL,
            pref     TEXT NOT NULL,
            PRIMARY KEY (guard_id, site_id)
        );

        CREATE TABLE IF NOT EXISTS compliance_items (
            id         TEXT PRIMARY KEY,
            name       TEXT NOT NULL,
            sort_order INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS guard_compliance (
            id               TEXT PRIMARY KEY,
            guard_id         TEXT NOT NULL,
            item_id          TEXT NOT NULL,
            checked          INTEGER DEFAULT 0,
            reference_no     TEXT DEFAULT '',
            expiry_date      TEXT,
            reminder_days    INTEGER DEFAULT 60,
            critical         INTEGER DEFAULT 0,
            file_filename    TEXT,
            show_to_customer INTEGER DEFAULT 0,
            UNIQUE(guard_id, item_id)
        );

        CREATE TABLE IF NOT EXISTS guard_leave (
            id         TEXT PRIMARY KEY,
            guard_id   TEXT NOT NULL,
            leave_type TEXT NOT NULL DEFAULT 'Fixed Leave',
            start_date TEXT NOT NULL,
            end_date   TEXT NOT NULL,
            notes      TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        -- One dated, sourced observation per row for a star-rating category
        -- with no data source elsewhere in this app (uniform, service,
        -- paperwork, conduct, versatility). Append-only history: the most
        -- recent row inside a rating window is that category's current
        -- score, older rows stay for trend/audit. 'note' is required — the
        -- rating system never scores anything without a documented reason.
        CREATE TABLE IF NOT EXISTS guard_rating_notes (
            id         TEXT PRIMARY KEY,
            guard_id   TEXT NOT NULL,
            category   TEXT NOT NULL,
            stars      INTEGER NOT NULL,   -- half-star steps, 0-10
            note       TEXT NOT NULL,
            source     TEXT DEFAULT '',
            entry_date TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        -- A company policy document admins upload (a PDF/doc, or just a
        -- description on its own). 'mandatory' policies must be signed by a
        -- guard before their FIRST clock-in — enforced server-side in the
        -- clock-in endpoint, not just hidden client-side. 'active=0' retires
        -- a policy (e.g. superseded by a new version) without deleting the
        -- signature audit trail of who signed the old one and when.
        CREATE TABLE IF NOT EXISTS policies (
            id            TEXT PRIMARY KEY,
            title         TEXT NOT NULL,
            description   TEXT DEFAULT '',
            file_filename TEXT DEFAULT '',
            mandatory     INTEGER DEFAULT 1,
            active        INTEGER DEFAULT 1,
            created_by    TEXT DEFAULT '',
            created_at    TEXT DEFAULT CURRENT_TIMESTAMP
        );

        -- One row per guard who has signed a policy — a guard signs each
        -- policy at most once (UNIQUE), by typing their name against an
        -- explicit "I have read and agree" acknowledgement. Never deleted by
        -- a guard; only an admin retiring the policy itself moves it out of
        -- the way of new sign-ins.
        CREATE TABLE IF NOT EXISTS policy_signatures (
            id          TEXT PRIMARY KEY,
            policy_id   TEXT NOT NULL,
            guard_id    TEXT NOT NULL,
            signed_name TEXT NOT NULL,
            signed_at   TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(policy_id, guard_id)
        );

        -- One row per submission of the public /apply job-application form.
        -- Deliberately separate from the guards table — an applicant is not
        -- a guard until an admin reviews them and explicitly creates one
        -- (Applicants tab: "Add as Guard", pre-filled from this record).
        CREATE TABLE IF NOT EXISTS job_applications (
            id              TEXT PRIMARY KEY,
            name            TEXT NOT NULL,
            email           TEXT NOT NULL,
            phone           TEXT NOT NULL,
            position        TEXT DEFAULT '',
            has_license     INTEGER DEFAULT 0,
            license_number  TEXT DEFAULT '',
            license_expiry  TEXT,
            experience      TEXT DEFAULT '',
            availability    TEXT DEFAULT '',
            message         TEXT DEFAULT '',
            resume_filename TEXT DEFAULT '',
            status          TEXT DEFAULT 'new',
            created_at      TEXT DEFAULT CURRENT_TIMESTAMP
        );

        -- One row per (guard, licence-or-compliance-item, threshold) reminder
        -- actually sent, so the expiry check never nags the same person about
        -- the same deadline twice.
        CREATE TABLE IF NOT EXISTS expiry_reminders_sent (
            id             TEXT PRIMARY KEY,
            guard_id       TEXT NOT NULL,
            item_key       TEXT NOT NULL,   -- 'license' or a compliance_items.id
            threshold_days INTEGER NOT NULL,
            sent_at        TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(guard_id, item_key, threshold_days)
        );

        -- Two-way admin <-> guard conversation thread, one row per message.
        -- Distinct from `reminders` (one-way, system/admin-broadcast notices):
        -- this is an actual back-and-forth per guard, so guards don't have to
        -- text or call the office for something the app can carry.
        CREATE TABLE IF NOT EXISTS messages (
            id          TEXT PRIMARY KEY,
            guard_id    TEXT NOT NULL,
            sender      TEXT NOT NULL,   -- 'admin' or 'guard'
            sender_name TEXT,
            body        TEXT NOT NULL,
            created_at  TEXT DEFAULT CURRENT_TIMESTAMP,
            read_at     TEXT
        );

        -- One row per guard: the status of their current/most recent query,
        -- so the Guard Portal can show "In Progress / Solved / Noted /
        -- Rejected" instead of a guard having to re-read the whole thread to
        -- tell whether anyone's actually looked at it. Cleared (deleted) when
        -- the guard starts a new query.
        CREATE TABLE IF NOT EXISTS guard_query_status (
            guard_id    TEXT PRIMARY KEY,
            status      TEXT NOT NULL DEFAULT 'open',
            updated_at  TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_by  TEXT
        );

        -- Singleton counter for guard support-ticket numbers. A dedicated
        -- table (rather than MAX(ticket_number) over guard_query_status)
        -- because that table's rows get deleted on "Clear Chat" — numbers
        -- must never be reused once issued.
        CREATE TABLE IF NOT EXISTS ticket_counter (
            id          INTEGER PRIMARY KEY CHECK (id=1),
            next_number INTEGER NOT NULL DEFAULT 1001
        );

        -- Singleton row — one VAPID keypair for the whole app, generated once
        -- (see init_db) and reused forever so existing push subscriptions
        -- don't silently break on the next restart/redeploy.
        CREATE TABLE IF NOT EXISTS push_config (
            id          INTEGER PRIMARY KEY CHECK (id=1),
            private_key TEXT NOT NULL,
            public_key  TEXT NOT NULL
        );

        -- One row per browser/device a guard has opted into push on. A guard
        -- can have several (phone + a second device), so this is keyed by
        -- endpoint, not guard_id.
        CREATE TABLE IF NOT EXISTS push_subscriptions (
            id         TEXT PRIMARY KEY,
            guard_id   TEXT NOT NULL,
            endpoint   TEXT NOT NULL UNIQUE,
            p256dh     TEXT NOT NULL,
            auth       TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        -- Keyword-matched canned answers. When a guard's message matches one,
        -- the FAQ auto-responder replies instantly instead of waiting on
        -- admin, and marks the guard's message as already handled.
        CREATE TABLE IF NOT EXISTS faqs (
            id         TEXT PRIMARY KEY,
            question   TEXT NOT NULL,
            keywords   TEXT NOT NULL,   -- comma-separated, matched case-insensitively as substrings
            answer     TEXT NOT NULL,
            active     INTEGER DEFAULT 1,
            sort_order INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        -- Flat key/value store for the guard support bot's knowledge base
        -- (contacts, pay-cycle info, rate table, roster rules, etc. — the
        -- fields the bot's system prompt references but can't know on its
        -- own). Deliberately not a rigid schema: these are one-off admin-
        -- filled facts, not records with their own lifecycle.
        CREATE TABLE IF NOT EXISTS bot_knowledge_base (
            key        TEXT PRIMARY KEY,
            value      TEXT NOT NULL DEFAULT '',
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_by TEXT
        );

        -- Feature flags for gradual rollout: a flag is either fully off, fully
        -- on, or on for a deterministic percentage of subjects (rollout_pct),
        -- so a given admin/guard consistently lands on the same side of a
        -- rollout instead of flipping on every request. See flag_enabled().
        CREATE TABLE IF NOT EXISTS feature_flags (
            key          TEXT PRIMARY KEY,
            enabled      INTEGER NOT NULL DEFAULT 0,
            rollout_pct  INTEGER NOT NULL DEFAULT 100,
            description  TEXT NOT NULL DEFAULT '',
            updated_at   TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_by   TEXT
        );
    ''')
    conn.commit()

    # Seed the standard compliance catalog once (id-based, so admins can't
    # accidentally duplicate it across restarts)
    COMPLIANCE_CATALOG = ['Covid-19 Vaccination','CPR Accreditation','Crowd Control Card',
        "Driver's Licence",'Firearms Licence','First Aid Certificate','Responsible Service of Alcohol',
        'VISA','White Card','Working With Children Check']
    if conn.execute('SELECT COUNT(*) FROM compliance_items').fetchone()[0] == 0:
        for i, name in enumerate(COMPLIANCE_CATALOG):
            conn.execute('INSERT INTO compliance_items (id,name,sort_order) VALUES (?,?,?)',
                         (str(uuid.uuid4()), name, i))
        conn.commit()

    # Seed a starter set of FAQ auto-replies once, so the feature is useful
    # out of the box — admin can edit, deactivate or add more from the app.
    # Order matters: match_faq() fires the FIRST keyword hit by sort_order, so
    # a narrow/specific question (e.g. a pay *error*) must sort before a
    # broader one that shares vocabulary (a general pay-day question) or the
    # broad one will always win.
    PAY_ERROR_Q  = "There's an error with my pay"
    PAY_ERROR_KW = 'pay error,wrong pay,underpaid,overpaid,pay issue,pay mistake,incorrect pay'
    PAY_ERROR_A  = ("Sorry to hear that. Please reply here with: (1) how much you received, "
                     "(2) how much you expected to receive, (3) your pay rate, (4) how many hours you worked, "
                     "and (5) which site you worked at — the office will investigate and get back to you.")
    OLD_PAYDAY_Q = 'When do I get paid?'
    OLD_PAYDAY_A = ("Pay is processed from your approved shift submissions. "
                     "Contact the office directly for payslip details.")
    FAQ_STARTERS = [
        ('How do I set my availability?', 'availability,day off,time off,leave,holiday',
         "You can set your own availability anytime from the Guard Portal menu → 'My Availability'. "
         "Pick free, partial or unavailable for any day and the office sees it instantly."),
        ('How do I report an incident?', 'incident,report,emergency',
         "Use the Guard Portal menu → 'Report Incident' to log it with photos and your location. "
         "For anything urgent, please call the office directly."),
        ('How do I clock in or out?', 'clock in,clock out,clocking',
         "Open 'My Shifts' in the Guard Portal and use the Clock In / Clock Out button on your shift — "
         "you'll need location access turned on at the site."),
        (PAY_ERROR_Q, PAY_ERROR_KW, PAY_ERROR_A),
        ('When is payment made?', 'pay day,payday,when do i get paid,when is pay,payment day,when is payment',
         "Pay runs every Friday."),
        ('Can I swap a shift with someone?', 'swap,cover my shift,someone take my shift',
         "Shift swaps aren't self-service yet — message the office here with the date and we'll help arrange cover."),
        ('When is the roster published?', 'roster,schedule published,new roster,when is roster',
         "The roster is published every Thursday."),
        ('How does someone apply for a job?', 'apply,job application,vacancy,hiring,want to apply,friend wants to apply',
         "We don't have an online application link yet — message the office here and we'll help with the application process."),
        ("I'm running late for my shift", "running late,late for shift,will be late",
         "Call the office immediately and message us here so we can notify the site."),
        ("I'm sick and can't make my shift", "sick,can't make my shift,calling in sick,unwell",
         "Call the office as soon as possible, and set yourself Unavailable in My Availability so we know for future shifts too."),
        ('How do I update my bank or contact details?', 'bank details,update my details,change my phone,change address,update bank',
         "Contact the office directly to update your bank or contact details."),
        ('I lost my security licence card', 'lost my licence,lost my card,licence missing,lost licence',
         "Contact the office immediately — you may also need to lodge a police report for a replacement."),
        ('Can I get more shifts or hours?', 'more shifts,more hours,extra shifts,pick up shifts',
         "Let the office know you're after more hours, and make sure your Availability is up to date so we can offer you shifts."),
        ('Which site am I working at?', 'which site,what site am i,where am i working,my site today',
         'Check "My Shifts" in the Guard Portal — it shows the site, address and time for each upcoming shift.'),
    ]
    if conn.execute('SELECT COUNT(*) FROM faqs').fetchone()[0] == 0:
        for i, (q, kw, a) in enumerate(FAQ_STARTERS):
            conn.execute('INSERT INTO faqs (id,question,keywords,answer,sort_order) VALUES (?,?,?,?,?)',
                         (str(uuid.uuid4()), q, kw, a, i))
        conn.commit()
    else:
        # Reconcile a DB seeded before this expanded FAQ set existed: repurpose
        # the old generic pay-day row into the pay-error FAQ (only if an admin
        # hasn't already edited it), then append any of the newer starters
        # that aren't present yet, matched by exact question text so nothing
        # is duplicated and no admin edit is ever overwritten.
        old_payday = conn.execute(
            'SELECT id FROM faqs WHERE question=? AND answer=?', (OLD_PAYDAY_Q, OLD_PAYDAY_A)).fetchone()
        if old_payday and not conn.execute(
                'SELECT 1 FROM faqs WHERE question=?', (PAY_ERROR_Q,)).fetchone():
            conn.execute('UPDATE faqs SET question=?,keywords=?,answer=? WHERE id=?',
                         (PAY_ERROR_Q, PAY_ERROR_KW, PAY_ERROR_A, old_payday[0]))
        for q, kw, a in FAQ_STARTERS:
            if not conn.execute('SELECT 1 FROM faqs WHERE question=?', (q,)).fetchone():
                n = conn.execute('SELECT COUNT(*) FROM faqs').fetchone()[0]
                conn.execute('INSERT INTO faqs (id,question,keywords,answer,sort_order) VALUES (?,?,?,?,?)',
                             (str(uuid.uuid4()), q, kw, a, n))
        conn.commit()

    # ── Schema migration: add any missing columns from older databases ──────────
    migrations = [
        # guards table new columns
        ("guards",      "phone",         "ALTER TABLE guards ADD COLUMN phone TEXT DEFAULT ''"),
        ("guards",      "email",         "ALTER TABLE guards ADD COLUMN email TEXT DEFAULT ''"),
        ("guards",      "notes",         "ALTER TABLE guards ADD COLUMN notes TEXT DEFAULT ''"),
        # sites table new columns
        ("sites",       "contact_name",  "ALTER TABLE sites ADD COLUMN contact_name TEXT DEFAULT ''"),
        ("sites",       "contact_phone", "ALTER TABLE sites ADD COLUMN contact_phone TEXT DEFAULT ''"),
        # submissions table new columns
        ("submissions", "admin_note",    "ALTER TABLE submissions ADD COLUMN admin_note TEXT DEFAULT ''"),
        ("submissions", "reviewed_by",   "ALTER TABLE submissions ADD COLUMN reviewed_by TEXT DEFAULT ''"),
        # admins table
        ("admins", "last_login",           "ALTER TABLE admins ADD COLUMN last_login TEXT"),
        ("admins", "must_change_password", "ALTER TABLE admins ADD COLUMN must_change_password INTEGER DEFAULT 0"),
        # sites table — geofence for GPS sign-in verification
        ("sites", "lat",             "ALTER TABLE sites ADD COLUMN lat REAL"),
        ("sites", "lng",             "ALTER TABLE sites ADD COLUMN lng REAL"),
        ("sites", "geofence_radius", "ALTER TABLE sites ADD COLUMN geofence_radius INTEGER DEFAULT 200"),
        # submissions table — captured sign-in location
        ("submissions", "lat",               "ALTER TABLE submissions ADD COLUMN lat REAL"),
        ("submissions", "lng",               "ALTER TABLE submissions ADD COLUMN lng REAL"),
        ("submissions", "distance_m",        "ALTER TABLE submissions ADD COLUMN distance_m REAL"),
        ("submissions", "location_verified", "ALTER TABLE submissions ADD COLUMN location_verified INTEGER DEFAULT 0"),
        # shifts table — draft/publish workflow for the roster grid.
        # DEFAULT 1 so shifts that already exist (and were already visible to
        # guards) stay visible; new shifts are inserted with published=0 explicitly.
        ("shifts", "published", "ALTER TABLE shifts ADD COLUMN published INTEGER DEFAULT 1"),
        # guards table — security licence detail + scheduling flags
        ("guards", "license_state",         "ALTER TABLE guards ADD COLUMN license_state TEXT DEFAULT ''"),
        ("guards", "license_expiry",        "ALTER TABLE guards ADD COLUMN license_expiry TEXT"),
        ("guards", "license_reminder_days", "ALTER TABLE guards ADD COLUMN license_reminder_days INTEGER DEFAULT 60"),
        ("guards", "license_critical",      "ALTER TABLE guards ADD COLUMN license_critical INTEGER DEFAULT 0"),
        ("guards", "license_file",          "ALTER TABLE guards ADD COLUMN license_file TEXT"),
        ("guards", "hide_on_schedule",      "ALTER TABLE guards ADD COLUMN hide_on_schedule INTEGER DEFAULT 0"),
        ("guards", "no_license_required",   "ALTER TABLE guards ADD COLUMN no_license_required INTEGER DEFAULT 0"),
        # An unavailability record with available_from set is a PARTIAL day:
        # the guard is tied up until that time and free afterwards ("free after
        # 6pm"). Empty/NULL keeps the original meaning — unavailable all day.
        ("guard_leave", "available_from",   "ALTER TABLE guard_leave ADD COLUMN available_from TEXT DEFAULT ''"),
        # Set only when the GUARD themselves last touched their availability
        # from the Guard Portal (per-day edit or the "confirm, no changes"
        # button) — never by an admin edit. Lets the admin board show whether
        # a guard's availability is fresh or stale.
        ("guards", "availability_confirmed_at", "ALTER TABLE guards ADD COLUMN availability_confirmed_at TEXT"),
        # Guard Portal login — mirrors the admin auth columns exactly.
        ("guards", "password_hash",        "ALTER TABLE guards ADD COLUMN password_hash TEXT"),
        ("guards", "salt",                 "ALTER TABLE guards ADD COLUMN salt TEXT"),
        ("guards", "must_change_password", "ALTER TABLE guards ADD COLUMN must_change_password INTEGER DEFAULT 0"),
        ("guards", "last_login",           "ALTER TABLE guards ADD COLUMN last_login TEXT"),
        # Missed clock-in escalation — dedupes the alert email per shift so a
        # repeat check never re-sends for the same miss (see check_missed_clockins).
        ("shifts", "missed_alert_sent_at", "ALTER TABLE shifts ADD COLUMN missed_alert_sent_at TEXT"),
        # Offline queue support — a guard with no signal queues a checkpoint
        # scan locally and replays it once back online. Unlike clock-in/out
        # (already naturally idempotent: a repeat is rejected with "already
        # clocked in/out"), a scan is a legitimate repeatable action, so a
        # replayed request needs its own dedup key to avoid a real double-scan
        # if the first attempt actually reached the server but the response
        # never made it back to the guard's phone.
        ("checkpoint_scans", "client_scan_id", "ALTER TABLE checkpoint_scans ADD COLUMN client_scan_id TEXT"),
        # "Clear Chat / Start New Query" — a guard can hide their own message
        # history once a query is resolved, without deleting anything: admins
        # still see the full thread (compliance), but the guard's own view
        # only shows messages sent after this cutoff.
        ("guards", "messages_cleared_before", "ALTER TABLE guards ADD COLUMN messages_cleared_before TEXT"),
        # Profile photo — settable by the guard themselves (Guard Portal) or
        # by an admin (useful before the guard has portal access at all).
        # Stored the same way every other upload in this app is: a filename
        # under UPLOADS_PATH, served back via the existing /uploads/ route.
        ("guards", "photo_filename", "ALTER TABLE guards ADD COLUMN photo_filename TEXT"),
        # Categorized support tickets — a guard's active query now carries a
        # human-facing reference number and a category picked from a fixed
        # list (see TICKET_CATEGORIES), set once when the ticket is opened.
        ("guard_query_status", "ticket_number", "ALTER TABLE guard_query_status ADD COLUMN ticket_number INTEGER"),
        ("guard_query_status", "category",      "ALTER TABLE guard_query_status ADD COLUMN category TEXT"),
        # Per-venue facts the guard support bot needs on hand (entry point,
        # parking, uniform, sign-in method) — kept on the site record itself
        # rather than a separate directory, so there's one place admins keep
        # site info current instead of two that can drift apart.
        ("sites", "entry_point",    "ALTER TABLE sites ADD COLUMN entry_point TEXT DEFAULT ''"),
        ("sites", "parking_note",   "ALTER TABLE sites ADD COLUMN parking_note TEXT DEFAULT ''"),
        ("sites", "uniform_note",   "ALTER TABLE sites ADD COLUMN uniform_note TEXT DEFAULT ''"),
        ("sites", "sign_in_method", "ALTER TABLE sites ADD COLUMN sign_in_method TEXT DEFAULT ''"),
        ("sites", "bot_notes",      "ALTER TABLE sites ADD COLUMN bot_notes TEXT DEFAULT ''"),
        # Digital ID card (guard portal). license_number/license_expiry and the
        # First Aid Certificate compliance item already carry the licence and
        # first-aid data — only genuinely new fields get new columns here, so
        # there's one source of truth for licence info, not two that drift.
        ("guards", "license_class",     "ALTER TABLE guards ADD COLUMN license_class TEXT DEFAULT ''"),
        ("guards", "blood_type",        "ALTER TABLE guards ADD COLUMN blood_type TEXT DEFAULT ''"),
        ("guards", "next_of_kin_name",  "ALTER TABLE guards ADD COLUMN next_of_kin_name TEXT DEFAULT ''"),
        ("guards", "next_of_kin_phone", "ALTER TABLE guards ADD COLUMN next_of_kin_phone TEXT DEFAULT ''"),
        ("guards", "access_level",      "ALTER TABLE guards ADD COLUMN access_level TEXT DEFAULT ''"),
        ("guards", "employee_no",       "ALTER TABLE guards ADD COLUMN employee_no TEXT DEFAULT ''"),
        # Break/resume on the Shift tab — nets break time out of total_hours at clock-out.
        ("shifts", "break_started_at", "ALTER TABLE shifts ADD COLUMN break_started_at TEXT"),
        ("shifts", "break_seconds",    "ALTER TABLE shifts ADD COLUMN break_seconds INTEGER DEFAULT 0"),
        # Manual licence-verification record (no public API exists for Victoria
        # Police's LARS register, so this tracks a human check rather than an
        # automatic one) — set only by the dedicated verify-license endpoint,
        # never by the general guard-update PUT, so it carries a real audit trail.
        ("guards", "license_verified_at", "ALTER TABLE guards ADD COLUMN license_verified_at TEXT"),
        ("guards", "license_verified_by", "ALTER TABLE guards ADD COLUMN license_verified_by TEXT DEFAULT ''"),
        # Opaque per-guard token for the public licence-verification page/QR
        # code — deliberately a separate random value, not the guard's own
        # id, so it can be rotated (badge lost/compromised) without touching
        # the guard's real internal id used everywhere else.
        ("guards", "public_verify_token", "ALTER TABLE guards ADD COLUMN public_verify_token TEXT"),
        # admins table — two-factor auth (TOTP). mfa_pending_secret holds a
        # freshly-generated secret during enrollment only; it's never treated
        # as active until the admin proves possession with a real code, so a
        # half-finished "Enable 2FA" click can never lock anyone out.
        ("admins", "mfa_secret",         "ALTER TABLE admins ADD COLUMN mfa_secret TEXT DEFAULT ''"),
        ("admins", "mfa_pending_secret", "ALTER TABLE admins ADD COLUMN mfa_pending_secret TEXT DEFAULT ''"),
        ("admins", "mfa_enabled",        "ALTER TABLE admins ADD COLUMN mfa_enabled INTEGER DEFAULT 0"),
        ("admins", "mfa_backup_codes",   "ALTER TABLE admins ADD COLUMN mfa_backup_codes TEXT DEFAULT ''"),
        # Data retention (Privacy Act 1988 APP 11.2 / Health Records Act 2001
        # (Vic)) — marks a guard record as already de-identified, so the
        # retention tool never re-processes it and admins can see it's done.
        ("guards", "anonymized_at", "ALTER TABLE guards ADD COLUMN anonymized_at TEXT"),
    ]
    existing_cols = {}
    newly_added = set()
    for table, col, sql in migrations:
        if table not in existing_cols:
            existing_cols[table] = {r[1] for r in conn.execute(f'PRAGMA table_info({table})').fetchall()}
        if col not in existing_cols[table]:
            conn.execute(sql)
            existing_cols[table].add(col)
            newly_added.add((table, col))
            logger.info(f'migration: added {table}.{col}', extra={'extra_fields': {'event': 'schema_migrated', 'table': table, 'column': col}})
    conn.commit()

    # Backfill: on the deploy that introduces missed-clock-in alerts, treat
    # every shift that already exists as already-alerted — otherwise the
    # first escalation check after this deploy would email about every
    # historical missed shift ever recorded, not just new ones going forward.
    if ('shifts', 'missed_alert_sent_at') in newly_added:
        conn.execute("UPDATE shifts SET missed_alert_sent_at=CURRENT_TIMESTAMP WHERE missed_alert_sent_at IS NULL")
        conn.commit()
        logger.info('missed-clock-in alerts: backfilled existing shifts — only new misses will notify',
                    extra={'extra_fields': {'event': 'missed_alert_backfill'}})

    # ── Roster seed for the week of 31 Aug – 6 Sep 2026 ──────────────────────
    # seed_data.py (run by the Procfile before this script, on every startup)
    # already loads the full 108-guard/60-site roster, including almost
    # everyone/everywhere below — so this only adds the names genuinely
    # missing from that master list, matched per-name (idempotent on every
    # restart), then the 2 shifts with a confirmed end time from the source
    # roster screenshots. A few names differ only by a middle name/initial
    # in seed_data.py's list (aliased below to the existing record instead
    # of creating a near-duplicate person).
    NAME_ALIASES = {
        'Ahmed Ilyas':        'Ahmed Khalid Ilyas',
        'Usama Khan Niazi':   'Usama arif Khan Niazi',
        'Justin Elzaibak':    'Justin L Elzaibak',
    }
    NEW_GUARDS = ['Abdullah Sajjad', 'Harman (BOS)', 'Shoaib Sherani', 'Faraz Ahmed Kazi',
                  'Sandeep Singh', 'Aman Verma', 'Vikramjeet Singh', 'Rohan Sharma']
    added_guards = 0
    for name in NEW_GUARDS:
        if not conn.execute('SELECT 1 FROM guards WHERE name=?', (name,)).fetchone():
            conn.execute('INSERT INTO guards (id,name) VALUES (?,?)', (str(uuid.uuid4()), name))
            added_guards += 1
    NEW_SITES = [('Skinny Dog Hotel', 'Prime VIC')]  # matches the client_name seed_data.py uses for its siblings
    added_sites = 0
    for name, client in NEW_SITES:
        if not conn.execute('SELECT 1 FROM sites WHERE name=?', (name,)).fetchone():
            conn.execute('INSERT INTO sites (id,name,client_name) VALUES (?,?,?)',
                         (str(uuid.uuid4()), name, client))
            added_sites += 1
    conn.commit()

    def _resolve_guard_id(name):
        row = conn.execute('SELECT id FROM guards WHERE name=?',
                            (NAME_ALIASES.get(name, name),)).fetchone()
        return row[0] if row else None
    def _resolve_site_id(name):
        row = conn.execute('SELECT id FROM sites WHERE name=?', (name,)).fetchone()
        return row[0] if row else None

    SEED_SHIFTS = [
        ('Usama Riaz',   'Anglers Tavern',   '2026-09-06', '06:30', '10:30'),
        ('Rohan Sharma', 'Skinny Dog Hotel', '2026-09-05', '19:00', '23:00'),
    ]
    # "Required" shifts: end time wasn't confirmed in the source roster (common in
    # hospitality security — the shift runs until the venue closes), so end_time
    # is left blank ('') and the UI shows "Required" instead of a bogus time.
    SEED_SHIFTS_OPEN_ENDED = [
        ('Harman (BOS)',        'Eureka Hotel', '2026-09-04', '20:00'),
        ('Mudassar Habib',      'Eureka Hotel', '2026-09-04', '20:00'),
        ('Usama Riaz',          'Eureka Hotel', '2026-09-05', '20:00'),
        ('Mudassar Habib',      'Eureka Hotel', '2026-09-05', '21:00'),
        ('Usama Riaz',          'Eureka Hotel', '2026-09-05', '21:00'),

        ('Joseph Greige',       'Gardiner Hotel', '2026-09-04', '18:00'),
        ('Ahmed Ilyas',         'Gardiner Hotel', '2026-09-04', '19:00'),
        ('Joseph Greige',       'Gardiner Hotel', '2026-09-05', '18:00'),
        ('Ahmed Ilyas',         'Gardiner Hotel', '2026-09-05', '19:00'),
        ('Georges Zaya',        'Gardiner Hotel', '2026-09-05', '20:00'),

        ('Abdullah Sajjad',     'Apollo Bay', '2026-09-05', '18:00'),

        ('Hilal Isik',          'Hotel Esplanade', '2026-09-04', '22:00'),
        ('Shoaib Sherani',      'Hotel Esplanade', '2026-09-04', '22:00'),
        ('Asad ullah Saleem',   'Hotel Esplanade', '2026-09-05', '22:00'),
        ('Faraz Ahmed Kazi',    'Hotel Esplanade', '2026-09-05', '22:00'),
        ('Hilal Isik',          'Hotel Esplanade', '2026-09-05', '22:00'),
        ('Ishtiyaq Ahmed',      'Hotel Esplanade', '2026-09-05', '22:00'),
        ('Jitender Singh',      'Hotel Esplanade', '2026-09-05', '22:00'),
        ('Shoaib Sherani',      'Hotel Esplanade', '2026-09-05', '22:00'),
        ('Usama Khan Niazi',    'Hotel Esplanade', '2026-09-05', '22:00'),

        ('Saied Shohani',       'Melbourne Public', '2026-08-31', '16:30'),
        ('Usama Riaz',          'Melbourne Public', '2026-08-31', '16:30'),
        ('Mohammad Sultan',     'Melbourne Public', '2026-09-04', '18:00'),

        ('Saied Shohani',       'Public House', '2026-09-04', '18:00'),
        ('Justin Elzaibak',     'Public House', '2026-09-05', '17:30'),
        ('Saied Shohani',       'Public House', '2026-09-05', '18:00'),
        ('Nikhil Goyal',        'Public House', '2026-09-05', '20:00'),

        ('Talha Kolcak',        'RSL on Bell', '2026-09-04', '18:00'),
        ('Talha Kolcak',        'RSL on Bell', '2026-09-05', '18:00'),

        ('Harshdeep Singh',     'Swan Hotel', '2026-09-04', '17:00'),
        ('Rahul Kumar',         'Swan Hotel', '2026-09-04', '22:00'),
        ('Zubair Mohammed',     'Swan Hotel', '2026-09-04', '22:00'),
        ('Rahul Kumar',         'Swan Hotel', '2026-09-05', '18:00'),
        ('Harshdeep Singh',     'Swan Hotel', '2026-09-05', '22:00'),
        ('Zubair Mohammed',     'Swan Hotel', '2026-09-05', '22:00'),

        ('Kartikay Sharma',     'The Continental Sorrento', '2026-09-05', '20:30'),
        ('Ali Hussaini',        'The Continental Sorrento', '2026-09-05', '21:00'),
        ('Usama Riaz',          'The Continental Sorrento', '2026-09-05', '21:00'),
        ('Zamin Rezai',         'The Continental Sorrento', '2026-09-05', '21:30'),

        ('Sandeep Singh',       'The Provincial Hotel', '2026-09-04', '20:00'),
        ('Aman Verma',          'The Provincial Hotel', '2026-09-04', '22:00'),
        ('Vikramjeet Singh',    'The Provincial Hotel', '2026-09-04', '22:00'),
        ('Sandeep Singh',       'The Provincial Hotel', '2026-09-05', '20:00'),
        ('Aman Verma',          'The Provincial Hotel', '2026-09-05', '22:00'),
        ('Vikramjeet Singh',    'The Provincial Hotel', '2026-09-05', '22:00'),

        ('Georges Zaya',        'Skinny Dog Hotel', '2026-09-04', '19:00'),
    ]
    seeded_shifts = 0
    for guard_name, site_name, d, st, et in SEED_SHIFTS + [(g, s, d, st, '') for g, s, d, st in SEED_SHIFTS_OPEN_ENDED]:
        gid, sid = _resolve_guard_id(guard_name), _resolve_site_id(site_name)
        if not gid or not sid:
            logger.warning(f'could not seed shift for {guard_name} @ {site_name} — guard or site not found',
                           extra={'extra_fields': {'event': 'shift_seed_skipped', 'guard_name': guard_name, 'site_name': site_name}})
            continue
        if not conn.execute('''SELECT 1 FROM shifts WHERE guard_id=? AND site_id=?
                                AND shift_date=? AND start_time=?''', (gid, sid, d, st)).fetchone():
            # published=1: this reflects an already-existing roster guards already
            # know about, not a new draft needing Publish & Notify.
            conn.execute('''INSERT INTO shifts (id,guard_id,site_id,shift_date,start_time,end_time,published)
                            VALUES (?,?,?,?,?,?,1)''', (str(uuid.uuid4()), gid, sid, d, st, et))
            seeded_shifts += 1
    conn.commit()
    logger.info(f'roster seed: {added_guards} new guards, {added_sites} new sites, {seeded_shifts} shifts added',
                extra={'extra_fields': {'event': 'roster_seeded', 'added_guards': added_guards, 'added_sites': added_sites, 'seeded_shifts': seeded_shifts}})

    # Always ensure the superadmin from env vars exists with correct password
    h, salt = hash_password(DEFAULT_ADMIN_PASSWORD)
    existing = conn.execute('SELECT id FROM admins WHERE email=?',
                            (DEFAULT_ADMIN_EMAIL.lower(),)).fetchone()
    if existing:
        conn.execute('''UPDATE admins SET password_hash=?, salt=?, role='superadmin', active=1
                        WHERE email=?''', (h, salt, DEFAULT_ADMIN_EMAIL.lower()))
        logger.info(f'superadmin password synced: {DEFAULT_ADMIN_EMAIL}', extra={'extra_fields': {'event': 'superadmin_synced'}})
    else:
        conn.execute('''INSERT INTO admins (id,name,email,password_hash,salt,role)
                        VALUES (?,?,?,?,?,'superadmin')''',
                     (str(uuid.uuid4()), DEFAULT_ADMIN_NAME, DEFAULT_ADMIN_EMAIL.lower(), h, salt))
        logger.info(f'superadmin created: {DEFAULT_ADMIN_EMAIL}', extra={'extra_fields': {'event': 'superadmin_created'}})
    conn.commit()

    # Case-insensitive unique email per guard, like admins_email — but only
    # among guards who actually have one on file (most don't yet), so this
    # never blocks on the many existing blank-email rows. Wrapped defensively:
    # if any two guards already share an email (in any case), creating the
    # index would throw and we'd rather log that for admin to clean up than
    # crash startup over it. Runs down here, after every guard-seeding step
    # above, so it sees the full roster rather than whatever existed when
    # schema migrations ran.
    try:
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS guards_email ON guards(lower(email)) WHERE email != ''")
        conn.commit()
    except sqlite3.IntegrityError as e:
        logger.warning('guards_email unique index not created — duplicate guard emails exist',
                       extra={'extra_fields': {'event': 'guards_email_index_skipped', 'error': str(e)}})

    # Offline checkpoint-scan replay dedup — see the migrations list above.
    conn.execute('''CREATE UNIQUE INDEX IF NOT EXISTS checkpoint_scans_client_scan_id
                    ON checkpoint_scans(client_scan_id) WHERE client_scan_id IS NOT NULL''')
    conn.commit()

    conn.execute('INSERT OR IGNORE INTO ticket_counter (id, next_number) VALUES (1, 1001)')
    for _, key, _ in BOT_KB_FIELDS:
        conn.execute('INSERT OR IGNORE INTO bot_knowledge_base (key, value) VALUES (?, ?)', (key, ''))
    conn.commit()

    # One-time VAPID keypair generation for Web Push — see push_config above.
    if PYWEBPUSH_OK and not conn.execute('SELECT 1 FROM push_config WHERE id=1').fetchone():
        try:
            priv_b64, pub_b64 = generate_vapid_keypair()
            conn.execute('INSERT INTO push_config (id, private_key, public_key) VALUES (1, ?, ?)',
                        (priv_b64, pub_b64))
            conn.commit()
            logger.info('push notifications: generated VAPID keypair', extra={'extra_fields': {'event': 'vapid_keypair_generated'}})
        except Exception as e:
            logger.warning('could not generate VAPID keys — push notifications disabled',
                           extra={'extra_fields': {'event': 'vapid_keypair_failed', 'error': str(e)}})

    # One-time bootstrap: every guard predates password logins, so give each
    # active one without a password a random temp password now rather than
    # locking 100+ guards out the moment this ships. Printed to the startup
    # log (not emailed — most guards have no email on file yet) so admin can
    # hand them out; admin can also reset any individual guard's password
    # later from the Guards tab, which does the same thing on demand.
    needs_password = conn.execute(
        "SELECT id,name,email FROM guards WHERE active=1 AND (password_hash IS NULL OR password_hash='')").fetchall()
    if needs_password:
        print(f'  Guard login rollout: generating temp passwords for {len(needs_password)} guard(s) —')
        for gid, gname, gemail in needs_password:
            temp_pw = secrets.token_urlsafe(6)
            h, salt = hash_password(temp_pw)
            conn.execute('UPDATE guards SET password_hash=?,salt=?,must_change_password=1 WHERE id=?',
                         (h, salt, gid))
            email_note = gemail or '(no email on file — add one before this guard can log in)'
            print(f'    {gname:<30} {email_note:<40} temp password: {temp_pw}')
        conn.commit()

    # Every guard gets a public-verification token up front (not generated
    # lazily on first QR view) so the admin UI can always show a working QR
    # code/link, even for a guard nobody has opened this tab for yet.
    needs_verify_token = conn.execute(
        "SELECT id FROM guards WHERE public_verify_token IS NULL OR public_verify_token=''").fetchall()
    if needs_verify_token:
        for (gid,) in needs_verify_token:
            conn.execute('UPDATE guards SET public_verify_token=? WHERE id=?',
                         (secrets.token_urlsafe(24), gid))
        conn.commit()
        logger.info(f'generated public verification tokens for {len(needs_verify_token)} guard(s)',
                    extra={'extra_fields': {'event': 'verify_tokens_generated', 'count': len(needs_verify_token)}})

    conn.close()

    # expiring_items()/check_expiry_reminders() read rows by column name (via
    # RL/R), which needs row_factory=sqlite3.Row — init_db's own bare
    # sqlite3.connect() above doesn't set that, so this runs on its own
    # get_db() connection instead, after the migration/seed work is committed.
    db = get_db()
    sent = check_expiry_reminders(db)
    if sent: logger.info(f'expiry check: {sent} new licence/compliance reminder(s) sent',
                         extra={'extra_fields': {'event': 'expiry_reminders_sent', 'count': sent}})
    db.close()

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def R(row):  return dict(row) if row else None
def RL(rows): return [dict(r) for r in rows]

# Guard rows are frequently sent to the admin browser wholesale (SELECT *) —
# strip the password material before that happens, the same way admins.
# password_hash/salt never leave the server for the admins table.
def no_secrets(g):
    if g:
        g.pop('password_hash', None); g.pop('salt', None)
    return g

def no_secrets_list(rows):
    for g in rows: no_secrets(g)
    return rows

def _normalize_person_name(s):
    return re.sub(r'\s+', ' ', re.sub(r'[^a-z0-9\s]', '', (s or '').lower())).strip()

def _name_tokens(s):
    return frozenset(_normalize_person_name(s).split())

def audit(conn, session, action, details=''):
    conn.execute('INSERT INTO audit_log (id,admin_id,admin_name,action,details) VALUES (?,?,?,?,?)',
                 (str(uuid.uuid4()), session.get('admin_id',''), session.get('name',''),
                  action, details))

def flag_enabled(db, key, subject_id=None):
    """Is this feature flag on for this subject (a guard_id/admin_id)?

    A disabled flag or an unknown key is always False. An enabled flag at
    rollout_pct=100 is True for everyone; at 0 it's False for everyone.
    Anywhere in between, a subject's bucket is a stable hash of key+subject_id
    (0-99) rather than random per-call, so the same guard/admin always lands
    on the same side of a given rollout instead of flickering on reload.
    A partial rollout with no subject_id to bucket on is False — there's no
    stable way to decide, and False is the safer default.
    """
    row = db.execute('SELECT enabled, rollout_pct FROM feature_flags WHERE key=?', (key,)).fetchone()
    if not row or not row['enabled']:
        return False
    pct = row['rollout_pct']
    if pct >= 100:
        return True
    if pct <= 0 or not subject_id:
        return False
    bucket = int(hashlib.sha256(f'{key}:{subject_id}'.encode()).hexdigest(), 16) % 100
    return bucket < pct

DAY_NAMES = ['Mon','Tue','Wed','Thu','Fri','Sat','Sun']

def delete_submissions(conn, ids, session):
    """Delete submissions and everything that hangs off them.

    A submission is the pay record behind an invoice line, so removing one is
    not just a row delete:
      - the guard's photo would otherwise be orphaned in uploads/
      - shifts.submission_id would point at a row that no longer exists
      - the audit entry has to name what went, since the row itself is gone
    Returns the number actually deleted.
    """
    deleted = 0
    for sid in ids:
        row = R(conn.execute('''SELECT sub.*, g.name as guard_name, s.name as site_name
                                FROM submissions sub
                                JOIN guards g ON g.id=sub.guard_id
                                JOIN sites  s ON s.id=sub.site_id
                                WHERE sub.id=?''', (sid,)).fetchone())
        if not row: continue
        if row.get('photo_filename'):
            try: os.remove(os.path.join(UPLOADS_PATH, row['photo_filename']))
            except OSError: pass  # already gone, or never written — not worth failing the delete
        conn.execute('UPDATE shifts SET submission_id=NULL WHERE submission_id=?', (sid,))
        conn.execute('DELETE FROM submissions WHERE id=?', (sid,))
        audit(conn, session, 'SUBMISSION_DELETE',
              f"{row['guard_name']} @ {row['site_name']} {row['shift_date']} "
              f"{row['total_hours']}h ({row['status']})")
        deleted += 1
    return deleted

_last_expiry_check = 0  # unix time; module-level throttle, resets on restart — fine, see check site
EXPIRY_THRESHOLDS = (30, 14, 3, 0)  # days out; 0 covers "already expired"

def expiring_items(conn, within_days=None):
    """Every guard licence / compliance item with an expiry date, each tagged
    with its days_left (negative = already expired). within_days filters to
    items due within that many days OR already expired; None returns all.
    Shared by the dashboard panel, the Guards list flag, the report, and the
    reminder check below, so all four agree on exactly the same set."""
    today = datetime.now().date()
    rows = []
    for g in RL(conn.execute('''SELECT id,name,license_number,license_expiry,license_reminder_days
                                FROM guards
                                WHERE active=1 AND no_license_required=0
                                  AND license_expiry IS NOT NULL AND license_expiry<>\'\'''').fetchall()):
        try: exp = datetime.strptime(g['license_expiry'], '%Y-%m-%d').date()
        except ValueError: continue
        rows.append({'guard_id':g['id'], 'guard_name':g['name'], 'item_key':'license',
                     'item_name':f"Security Licence {g['license_number'] or ''}".strip(),
                     'expiry_date':g['license_expiry'], 'reminder_days':g['license_reminder_days'] or 60,
                     'days_left':(exp-today).days})
    for gc in RL(conn.execute('''SELECT gc.item_id, gc.expiry_date, gc.reminder_days,
                                        g.id as guard_id, g.name as guard_name, ci.name as item_name
                                 FROM guard_compliance gc
                                 JOIN guards g ON g.id=gc.guard_id
                                 JOIN compliance_items ci ON ci.id=gc.item_id
                                 WHERE g.active=1 AND gc.checked=1
                                   AND gc.expiry_date IS NOT NULL AND gc.expiry_date<>\'\'''').fetchall()):
        try: exp = datetime.strptime(gc['expiry_date'], '%Y-%m-%d').date()
        except ValueError: continue
        rows.append({'guard_id':gc['guard_id'], 'guard_name':gc['guard_name'], 'item_key':gc['item_id'],
                     'item_name':gc['item_name'], 'expiry_date':gc['expiry_date'],
                     'reminder_days':gc['reminder_days'] or 60, 'days_left':(exp-today).days})
    if within_days is not None:
        rows = [r for r in rows if r['days_left'] <= within_days]
    rows.sort(key=lambda r: r['days_left'])
    return rows

def check_expiry_reminders(conn):
    """Fire the 30/14/3-day-out and expired reminders: an in-app reminder for
    the guard (existing Guard Portal popup) plus an admin email, deduped
    per (guard, item, threshold) via expiry_reminders_sent so nobody gets the
    same warning twice. Safe to call often — most calls find nothing new due.

    Each item fires AT MOST ONE reminder per check: the tightest threshold it
    has actually crossed (e.g. something 5 days overdue is just "expired",
    not "expired" + "3 days" + "14 days" + "30 days" all at once because
    today happens to be the first time anyone checked). If a still-tighter
    threshold is crossed later, that fires as its own, separate reminder.
    """
    sent = 0
    for item in expiring_items(conn):
        bucket = next((t for t in sorted(EXPIRY_THRESHOLDS) if item['days_left'] <= t), None)
        if bucket is None:
            continue  # not within any threshold yet
        already = conn.execute(
            'SELECT 1 FROM expiry_reminders_sent WHERE guard_id=? AND item_key=? AND threshold_days=?',
            (item['guard_id'], item['item_key'], bucket)).fetchone()
        if already:
            continue
        when = f"expired {-item['days_left']} day(s) ago" if item['days_left']<0 \
               else f"expires in {item['days_left']} day(s)" if item['days_left']>0 else 'expires today'
        conn.execute('INSERT INTO reminders (id,guard_id,message) VALUES (?,?,?)',
                    (str(uuid.uuid4()), item['guard_id'],
                     f"{item['item_name']} {when} ({item['expiry_date']}). Please renew and update your details."))
        send_email(DEFAULT_ADMIN_EMAIL, f'{COMPANY_NAME}: {item["item_name"]} {when}',
                   f"{item['guard_name']}'s {item['item_name']} {when} (on {item['expiry_date']}).")
        conn.execute('''INSERT INTO expiry_reminders_sent (id,guard_id,item_key,threshold_days)
                        VALUES (?,?,?,?)''',
                    (str(uuid.uuid4()), item['guard_id'], item['item_key'], bucket))
        sent += 1
    if sent: conn.commit()
    return sent

# Runs on its own timer (see _escalation_loop) rather than being piggybacked
# on an admin page load like check_expiry_reminders — a missed shift needs
# to reach someone within minutes, not whenever an admin next opens the
# dashboard, which could be hours later or not at all that day.
ESCALATION_INTERVAL_SECONDS = 5 * 60

def check_missed_clockins(conn):
    """Email admin the moment a scheduled shift crosses the missed-clock-in
    grace period (CLOCK_IN_GRACE_MINUTES) with nobody having clocked in, and
    nudge the guard in-app too. Deduped per shift via shifts.missed_alert_sent_at
    so a repeat check never re-sends for the same miss. Safe to call often —
    most calls find nothing new due.
    """
    now = datetime.now()
    cutoff_date = (now - timedelta(days=1)).strftime('%Y-%m-%d')
    candidates = RL(conn.execute('''
        SELECT sh.*, g.name as guard_name, s.name as site_name, s.client_name
        FROM shifts sh
        JOIN guards g ON g.id = sh.guard_id
        JOIN sites  s ON s.id = sh.site_id
        WHERE sh.cancelled = 0 AND sh.clock_in_at IS NULL
          AND sh.missed_alert_sent_at IS NULL AND sh.shift_date >= ?
    ''', (cutoff_date,)).fetchall())
    sent = 0
    for sh in candidates:
        try:
            start_dt = datetime.strptime(f"{sh['shift_date']} {sh['start_time']}", '%Y-%m-%d %H:%M')
        except ValueError:
            continue
        if now <= start_dt + timedelta(minutes=CLOCK_IN_GRACE_MINUTES):
            continue  # not missed yet
        late_by = int((now - start_dt).total_seconds() // 60)
        send_email(DEFAULT_ADMIN_EMAIL,
                   f'{COMPANY_NAME}: Missed clock-in — {sh["guard_name"]} @ {sh["site_name"]}',
                   f"{sh['guard_name']} was due to start at {sh['site_name']} ({sh['client_name']}) "
                   f"at {sh['start_time']} on {sh['shift_date']} and hasn't clocked in "
                   f"({late_by} minute(s) late). Please check in with them.")
        conn.execute('INSERT INTO reminders (id,guard_id,message) VALUES (?,?,?)',
                    (str(uuid.uuid4()), sh['guard_id'],
                     f"You were due to start at {sh['site_name']} at {sh['start_time']} and haven't "
                     f"clocked in yet. Please clock in now or contact your supervisor."))
        conn.execute('UPDATE shifts SET missed_alert_sent_at=? WHERE id=?', (now.isoformat(), sh['id']))
        audit(conn, {'admin_id':'','name':'System'}, 'MISSED_CLOCKIN_ALERT',
              f"{sh['guard_name']} @ {sh['site_name']} — {sh['shift_date']} {sh['start_time']} ({late_by}m late)")
        sent += 1
    if sent: conn.commit()
    return sent

def _escalation_loop():
    while True:
        time.sleep(ESCALATION_INTERVAL_SECONDS)
        try:
            db = get_db()
            check_missed_clockins(db)
            db.close()
        except Exception as e:
            logger.error('escalation: missed clock-in check failed', extra={'extra_fields': {'event': 'escalation_check_failed', 'error': str(e)}})

AVAIL_STALE_DAYS = 14  # matches the threshold the admin board already uses for its freshness flag

def guard_availability_status(conn, guard_id, date):
    """What the guard said about one date, for the Add/Edit Shift modal and
    the server-side conflict check on save. Three real states, not two:
    a leave record says 'off' or 'partial' outright; no record could mean
    the guard confirmed they're free, OR it could mean they've simply never
    told the app anything — those must not be conflated, so 'unknown' covers
    both no-confirmation-ever and a confirmation stale enough not to trust.
    Returns {status, available_from, confirmed_at}."""
    leave = R(conn.execute('''SELECT available_from FROM guard_leave
                              WHERE guard_id=? AND start_date<=? AND end_date>=?
                              LIMIT 1''', (guard_id, date, date)).fetchone())
    guard = R(conn.execute('SELECT availability_confirmed_at FROM guards WHERE id=?', (guard_id,)).fetchone())
    confirmed_at = guard['availability_confirmed_at'] if guard else None
    if leave:
        return {'status': 'partial' if leave['available_from'] else 'off',
                'available_from': leave['available_from'] or None, 'confirmed_at': confirmed_at}
    if confirmed_at:
        days_since = (datetime.now() - datetime.fromisoformat(confirmed_at)).days
        if days_since <= AVAIL_STALE_DAYS:
            return {'status': 'free_confirmed', 'available_from': None, 'confirmed_at': confirmed_at}
    return {'status': 'unknown', 'available_from': None, 'confirmed_at': confirmed_at}

def availability_conflict(conn, guard_id, date, start_time):
    """None if no conflict, else a short human string describing it — used
    both for the audit trail on save and to build the modal's warning."""
    a = guard_availability_status(conn, guard_id, date)
    if a['status'] == 'off':
        return 'guard said Unavailable this day'
    if a['status'] == 'partial' and start_time < a['available_from']:
        return f"guard said Free from {a['available_from']}, shift starts {start_time}"
    return None

def duplicate_shift(conn, guard_id, site_id, date, start_time):
    """True if this guard already has a non-cancelled shift at this site,
    date and start time — the bulk-import tools (OCR screenshot import,
    paste-a-roster) re-check the same thing client-side before create so a
    re-uploaded roster shows already-scheduled rows instead of silently
    duplicating them, but POST /api/shifts has no server-side memory of
    that review, so this gives it one too (as a warning, not a block — the
    single-shift Add Shift form deliberately keeps the freedom to
    intentionally double-book a correction)."""
    return conn.execute('''SELECT 1 FROM shifts WHERE guard_id=? AND site_id=? AND shift_date=?
                            AND start_time=? AND cancelled=0''',
                         (guard_id, site_id, date, start_time)).fetchone() is not None

def client_eligible_guards(conn, site_id):
    """Guards a CLIENT (not admin) may assign to their own site: anyone
    who's actually worked there in the last 90 days, or whom an admin has
    explicitly marked 'preferred' for it — minus anyone admin has
    blacklisted from it. Never the full company roster; mirrors the exact
    scoping /api/client/guards already uses for read access, so a client
    can't see or pick guards who have nothing to do with their site."""
    return RL(conn.execute('''
        SELECT DISTINCT g.id, g.name, g.license_number
        FROM guards g
        WHERE g.active=1 AND (
            g.id IN (SELECT guard_id FROM shifts
                     WHERE site_id=? AND cancelled=0 AND shift_date >= date('now','-90 days'))
            OR g.id IN (SELECT guard_id FROM guard_site_prefs WHERE site_id=? AND pref='preferred')
        )
        AND g.id NOT IN (SELECT guard_id FROM guard_site_prefs WHERE site_id=? AND pref='blacklist')
        ORDER BY g.name
    ''', (site_id, site_id, site_id)).fetchall())

def match_faq(conn, body):
    """First active FAQ (by sort_order) whose keyword list has a hit in body,
    matched case-insensitively as a plain substring. None if nothing matches."""
    text = (body or '').lower()
    faqs = RL(conn.execute('SELECT * FROM faqs WHERE active=1 ORDER BY sort_order').fetchall())
    for faq in faqs:
        for kw in faq['keywords'].split(','):
            kw = kw.strip().lower()
            if kw and kw in text:
                return faq
    return None

# ─── Invoice helpers ──────────────────────────────────────────────────────────
def invoice_query(qs):
    params, where = [], ["sub.status='approved'"]
    if qs.get('client_name'): where.append('s.client_name=?');    params.append(qs['client_name'][0])
    if qs.get('site_id'):     where.append('sub.site_id=?');       params.append(qs['site_id'][0])
    if qs.get('date_from'):   where.append('sub.shift_date>=?');   params.append(qs['date_from'][0])
    if qs.get('date_to'):     where.append('sub.shift_date<=?');   params.append(qs['date_to'][0])
    db   = get_db()
    rows = RL(db.execute(f'''
        SELECT sub.*, g.name as guard_name, s.name as site_name, s.client_name,
               COALESCE(r.rate, g.base_rate) as rate
        FROM submissions sub
        JOIN guards g ON g.id=sub.guard_id
        JOIN sites  s ON s.id=sub.site_id
        LEFT JOIN rates r ON r.guard_id=sub.guard_id AND r.site_id=sub.site_id
        WHERE {" AND ".join(where)}
        ORDER BY sub.shift_date ASC, g.name ASC
    ''', params).fetchall())
    db.close()
    for r in rows:
        r['amount'] = round(r['total_hours'] * r['rate'], 2)
    return rows, round(sum(r['amount'] for r in rows), 2)

# ─── PDF Generator ────────────────────────────────────────────────────────────
def make_pdf(rows, client_name, date_from, date_to, total):
    from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    navy = colors.HexColor('#1a2744'); gold = colors.HexColor('#c9a84c')
    lg   = colors.HexColor('#f1f5f9')
    buf  = io.BytesIO()
    doc  = SimpleDocTemplate(buf, pagesize=A4, leftMargin=20*mm, rightMargin=20*mm,
                              topMargin=20*mm, bottomMargin=20*mm)
    ss   = getSampleStyleSheet()
    def P(txt, **kw): return Paragraph(txt, ParagraphStyle('x', parent=ss['Normal'], **kw))
    story = [
        P(COMPANY_NAME, fontSize=22, textColor=navy, fontName='Helvetica-Bold', spaceAfter=2),
        P('Security Services', fontSize=10, textColor=colors.HexColor('#64748b')),
        Spacer(1, 8*mm),
    ]
    inv_no = f"INV-{datetime.now().strftime('%Y%m%d%H%M')}"
    meta   = Table([['INVOICE', inv_no],['Date:', datetime.now().strftime('%d/%m/%Y')],
                    ['Period:', f"{date_from} — {date_to}"],['Bill To:', client_name]],
                   colWidths=[35*mm, 100*mm])
    meta.setStyle(TableStyle([
        ('FONTNAME',(0,0),(0,0),'Helvetica-Bold'),('FONTSIZE',(0,0),(0,0),14),
        ('TEXTCOLOR',(0,0),(0,0),navy),('FONTNAME',(1,0),(1,0),'Helvetica-Bold'),
        ('FONTSIZE',(1,0),(1,0),14),('TEXTCOLOR',(1,0),(1,0),gold),
        ('FONTNAME',(0,1),(0,-1),'Helvetica-Bold'),('FONTSIZE',(0,1),(0,-1),9),
        ('TEXTCOLOR',(0,1),(0,-1),colors.HexColor('#64748b')),
        ('FONTSIZE',(1,1),(1,-1),10),('TEXTCOLOR',(1,1),(1,-1),navy),
        ('BOTTOMPADDING',(0,0),(-1,-1),3),
    ]))
    story += [meta, Spacer(1,8*mm)]
    hdrs = ['Date','Guard','Site','Start','End','Hrs','Rate','Amount']
    td   = [hdrs] + [[r['shift_date'],r['guard_name'],r['site_name'],
                       r['start_time'],r['end_time'],f"{r['total_hours']:.2f}",
                       f"${r['rate']:.2f}",f"${r['amount']:.2f}"] for r in rows]
    cw   = [22*mm,35*mm,35*mm,16*mm,16*mm,14*mm,20*mm,22*mm]
    t    = Table(td, colWidths=cw, repeatRows=1)
    t.setStyle(TableStyle([
        ('BACKGROUND',(0,0),(-1,0),navy),('TEXTCOLOR',(0,0),(-1,0),colors.white),
        ('FONTNAME',(0,0),(-1,0),'Helvetica-Bold'),('FONTSIZE',(0,0),(-1,0),8),
        ('ALIGN',(0,0),(-1,0),'CENTER'),('BOTTOMPADDING',(0,0),(-1,0),6),
        ('TOPPADDING',(0,0),(-1,0),6),('FONTSIZE',(0,1),(-1,-1),8),
        ('TEXTCOLOR',(0,1),(-1,-1),colors.HexColor('#1e293b')),
        ('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,lg]),
        ('ALIGN',(5,1),(-1,-1),'RIGHT'),('BOTTOMPADDING',(0,1),(-1,-1),5),
        ('TOPPADDING',(0,1),(-1,-1),5),
        ('GRID',(0,0),(-1,-1),0.3,colors.HexColor('#e2e8f0')),
        ('LINEBELOW',(0,0),(-1,0),1,navy),
    ]))
    story += [t, Spacer(1,6*mm)]
    total_tbl = Table([['','','','','','','TOTAL HOURS:',f"{sum(r['total_hours'] for r in rows):.2f}"],
                        ['','','','','','','TOTAL DUE:',f'${total:.2f} AUD']],
                       colWidths=cw)
    total_tbl.setStyle(TableStyle([
        ('FONTNAME',(6,0),(7,1),'Helvetica-Bold'),('FONTSIZE',(6,0),(7,1),10),
        ('TEXTCOLOR',(6,0),(6,1),colors.HexColor('#64748b')),
        ('TEXTCOLOR',(7,0),(7,0),colors.HexColor('#1a2744')),
        ('TEXTCOLOR',(7,1),(7,1),navy),('FONTSIZE',(7,1),(7,1),12),
        ('ALIGN',(6,0),(7,1),'RIGHT'),
        ('LINEABOVE',(6,0),(7,1),1.5,navy),('TOPPADDING',(0,0),(-1,-1),4),
    ]))
    story += [total_tbl, Spacer(1,10*mm),
              P('Thank you for your business.', fontSize=10, textColor=colors.HexColor('#64748b')),
              P('Payment due within 30 days of invoice date.', fontSize=10,
                textColor=colors.HexColor('#64748b'))]
    doc.build(story)
    buf.seek(0)
    return buf.read()

# ─── Excel Generator ──────────────────────────────────────────────────────────
def make_xlsx(rows, client_name, date_from, date_to, total):
    wb   = Workbook()
    ws   = wb.active
    ws.title = 'Invoice'
    nvf  = PatternFill('solid', fgColor='1A2744')
    grf  = PatternFill('solid', fgColor='F1F5F9')
    whtF = Font(color='FFFFFF', bold=True, size=11)
    thin = Side(style='thin', color='CBD5E1')
    brd  = Border(left=thin, right=thin, top=thin, bottom=thin)
    ctr  = Alignment(horizontal='center', vertical='center')
    rgt  = Alignment(horizontal='right',  vertical='center')
    mid  = Alignment(vertical='center')
    def cell(r, c, val, font=None, fill=None, align=None, border=None):
        ce = ws.cell(r, c, val)
        if font:   ce.font   = font
        if fill:   ce.fill   = fill
        if align:  ce.alignment = align
        if border: ce.border = border
        return ce
    ws.merge_cells('A1:I1')
    cell(1,1, COMPANY_NAME, font=Font(color='1A2744',bold=True,size=16), align=ctr)
    ws.row_dimensions[1].height = 32
    ws.merge_cells('A2:I2')
    cell(2,1, 'Security Services Invoice', font=Font(color='64748B',size=11), align=ctr)
    ws.row_dimensions[2].height = 20
    ws.append([])
    inv_no = f"INV-{datetime.now().strftime('%Y%m%d%H%M')}"
    for la, va, le, ve in [('Invoice #:', inv_no, 'Date:', datetime.now().strftime('%d/%m/%Y')),
                            ('Period:', f"{date_from or '—'} — {date_to or '—'}",
                             'Bill To:', client_name or 'All Clients')]:
        ws.append([la, va, '', '', le, ve])
        r = ws.max_row
        for c, fnt in [(1, Font(color='64748B',bold=True,size=9)),
                       (2, Font(color='1A2744',size=10)),
                       (5, Font(color='64748B',bold=True,size=9)),
                       (6, Font(color='1A2744',size=10))]:
            ws.cell(r, c).font = fnt
    ws.append([])
    hdrs = ['Date','Guard','Site','Client','Start','End','Hours','Rate (AUD)','Amount (AUD)']
    ws.append(hdrs)
    hr = ws.max_row
    for c in range(1, len(hdrs)+1):
        ws.cell(hr,c).fill   = nvf
        ws.cell(hr,c).font   = whtF
        ws.cell(hr,c).alignment = ctr
        ws.cell(hr,c).border = brd
    ws.row_dimensions[hr].height = 22
    total_hrs = 0
    for i, r in enumerate(rows):
        ws.append([r['shift_date'],r['guard_name'],r['site_name'],r['client_name'],
                   r['start_time'],r['end_time'],
                   round(r['total_hours'],2), round(r['rate'],2), r['amount']])
        total_hrs += r['total_hours']
        dr = ws.max_row
        fl = grf if i % 2 == 1 else None
        for c in range(1, len(hdrs)+1):
            ce = ws.cell(dr, c)
            if fl: ce.fill = fl
            ce.border = brd
            ce.alignment = rgt if c >= 7 else mid
        ws.row_dimensions[dr].height = 18
    top_b = Border(top=Side(style='medium', color='1A2744'))
    for label, val in [('TOTAL HOURS:', f"{total_hrs:.2f}"), ('TOTAL DUE:', f'${total:,.2f} AUD')]:
        ws.append(['','','','','','','',label,val])
        r = ws.max_row
        ws.cell(r,8).font = Font(color='64748B',bold=True,size=11)
        ws.cell(r,9).font = Font(color='1A2744',bold=True,size=12)
        ws.cell(r,8).alignment = rgt; ws.cell(r,9).alignment = rgt
        ws.cell(r,8).border = top_b; ws.cell(r,9).border = top_b
        ws.row_dimensions[r].height = 22
    for c, w in enumerate([12,22,22,16,8,8,8,14,15], 1):
        ws.column_dimensions[get_column_letter(c)].width = w
    xb = io.BytesIO(); wb.save(xb); xb.seek(0)
    return xb.read()

# ─── Reports hub ──────────────────────────────────────────────────────────────
def rows_to_csv(headers, rows):
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(headers)
    for r in rows: w.writerow(r)
    return ('\ufeff'+buf.getvalue()).encode('utf-8')

def rows_to_xlsx(headers, rows, title='Report'):
    wb = Workbook(); ws = wb.active; ws.title = (title[:31] or 'Report')
    navy = PatternFill('solid', fgColor='1A2744')
    white_bold = Font(color='FFFFFF', bold=True, size=11)
    ws.append(headers)
    for c in range(1, len(headers)+1):
        ce = ws.cell(1, c); ce.fill = navy; ce.font = white_bold
    for r in rows: ws.append(r)
    for i, h in enumerate(headers, 1):
        vals = [str(h)] + [str(r[i-1]) for r in rows]
        ws.column_dimensions[get_column_letter(i)].width = min(max(max(len(v) for v in vals)+2, 10), 40)
    buf = io.BytesIO(); wb.save(buf); buf.seek(0)
    return buf.read()

def _date_where(qs, col, where, params):
    if qs.get('date_from'): where.append(f'{col}>=?'); params.append(qs['date_from'][0])
    if qs.get('date_to'):   where.append(f'{col}<=?'); params.append(qs['date_to'][0])

def report_schedule_by_guard(qs):
    where, params = ['sh.cancelled=0'], []
    _date_where(qs, 'sh.shift_date', where, params)
    db = get_db()
    rows = with_shift_status(RL(db.execute(f'''
        SELECT sh.*, g.name as guard_name, s.name as site_name, s.client_name
        FROM shifts sh JOIN guards g ON g.id=sh.guard_id JOIN sites s ON s.id=sh.site_id
        WHERE {" AND ".join(where)} ORDER BY g.name, sh.shift_date, sh.start_time
    ''', params).fetchall()))
    db.close()
    headers = ['Guard','Site','Client','Date','Start','End','Position','Status']
    data = [[r['guard_name'],r['site_name'],r['client_name'],r['shift_date'],
             r['start_time'],r['end_time'] or 'Required',r['position'] or '—',r['status']] for r in rows]
    return headers, data

def report_schedule_by_site(qs):
    where, params = ['sh.cancelled=0'], []
    _date_where(qs, 'sh.shift_date', where, params)
    db = get_db()
    rows = with_shift_status(RL(db.execute(f'''
        SELECT sh.*, g.name as guard_name, s.name as site_name, s.client_name
        FROM shifts sh JOIN guards g ON g.id=sh.guard_id JOIN sites s ON s.id=sh.site_id
        WHERE {" AND ".join(where)} ORDER BY s.name, sh.shift_date, sh.start_time
    ''', params).fetchall()))
    db.close()
    headers = ['Site','Client','Guard','Date','Start','End','Position','Status']
    data = [[r['site_name'],r['client_name'],r['guard_name'],r['shift_date'],
             r['start_time'],r['end_time'] or 'Required',r['position'] or '—',r['status']] for r in rows]
    return headers, data

def report_timesheet_approved(qs):
    where, params = ["sub.status='approved'"], []
    _date_where(qs, 'sub.shift_date', where, params)
    db = get_db()
    rows = RL(db.execute(f'''
        SELECT sub.*, g.name as guard_name, g.license_number, s.name as site_name, s.client_name,
               COALESCE(r.rate, g.base_rate) as rate
        FROM submissions sub
        JOIN guards g ON g.id=sub.guard_id
        JOIN sites  s ON s.id=sub.site_id
        LEFT JOIN rates r ON r.guard_id=sub.guard_id AND r.site_id=sub.site_id
        WHERE {" AND ".join(where)} ORDER BY sub.shift_date, g.name
    ''', params).fetchall())
    db.close()
    headers = ['Date','Guard','Licence #','Site','Client','Start','End','Hours','Rate','Amount','Verified']
    data = [[r['shift_date'], r['guard_name'], r['license_number'] or '—', r['site_name'], r['client_name'],
             r['start_time'], r['end_time'], r['total_hours'], r['rate'],
             round(r['total_hours']*r['rate'],2), 'Yes' if r.get('location_verified') else 'No'] for r in rows]
    return headers, data

def report_timesheet_with_notes(qs):
    where, params = ["sub.status='approved'"], []
    _date_where(qs, 'sub.shift_date', where, params)
    db = get_db()
    rows = RL(db.execute(f'''
        SELECT sub.*, g.name as guard_name, s.name as site_name
        FROM submissions sub JOIN guards g ON g.id=sub.guard_id JOIN sites s ON s.id=sub.site_id
        WHERE {" AND ".join(where)} ORDER BY sub.shift_date, g.name
    ''', params).fetchall())
    db.close()
    headers = ['Date','Guard','Site','Start','End','Hours','Notes']
    data = [[r['shift_date'], r['guard_name'], r['site_name'], r['start_time'], r['end_time'],
             r['total_hours'], r['notes'] or ''] for r in rows]
    return headers, data

def report_activity_slip(qs):
    rows, total = invoice_query(qs)
    headers = ['Date','Guard','Site','Client','Start','End','Hours','Rate','Amount']
    data = [[r['shift_date'],r['guard_name'],r['site_name'],r['client_name'],
             r['start_time'],r['end_time'],r['total_hours'],r['rate'],r['amount']] for r in rows]
    data.append(['','','','','','','','TOTAL', round(total,2)])
    return headers, data

def report_live_operations(qs):
    today = datetime.now().strftime('%Y-%m-%d')
    where, params = ['sh.cancelled=0'], []
    where.append('sh.shift_date>=?'); params.append(qs.get('date_from',[today])[0])
    where.append('sh.shift_date<=?'); params.append(qs.get('date_to',[today])[0])
    db = get_db()
    rows = with_shift_status(RL(db.execute(f'''
        SELECT sh.*, g.name as guard_name, s.name as site_name, s.client_name
        FROM shifts sh JOIN guards g ON g.id=sh.guard_id JOIN sites s ON s.id=sh.site_id
        WHERE {" AND ".join(where)} ORDER BY sh.shift_date, sh.start_time
    ''', params).fetchall()))
    db.close()
    def verify_label(r):
        if r['status'] not in ('in_progress','completed'): return '—'
        ok = r.get('clock_in_verified') and (r['status']!='completed' or r.get('clock_out_verified'))
        return 'Verified' if ok else 'Unverified'
    headers = ['Site','Guard','Position','Status','Start Time','End Time','Verification']
    data = [[r['site_name'], r['guard_name'], r['position'] or '—', r['status'],
             r['clock_in_at'] or '—', r['clock_out_at'] or '—', verify_label(r)] for r in rows]
    return headers, data

def report_guard_listing(qs):
    db = get_db()
    rows = RL(db.execute('SELECT * FROM guards ORDER BY active DESC, name').fetchall())
    db.close()
    headers = ['Name','Licence #','Phone','Email','Base Rate','Status']
    data = [[r['name'], r['license_number'] or '—', r['phone'] or '—', r['email'] or '—',
             r['base_rate'], 'Active' if r['active'] else 'Inactive'] for r in rows]
    return headers, data

def report_licence(qs):
    db = get_db()
    rows = RL(db.execute('SELECT * FROM guards WHERE active=1 ORDER BY name').fetchall())
    db.close()
    headers = ['Name','Licence #','Phone','Licence On File']
    data = [[r['name'], r['license_number'] or '—', r['phone'] or '—',
             'Yes' if r['license_number'] else 'No'] for r in rows]
    return headers, data

def report_licenses_expiring(qs):
    db = get_db()
    rows = expiring_items(db)
    db.close()
    headers = ['Guard','Item','Expiry Date','Days Left','Status']
    data = [[r['guard_name'], r['item_name'], r['expiry_date'], r['days_left'],
             'Expired' if r['days_left']<0 else 'Expires Today' if r['days_left']==0 else 'Upcoming'] for r in rows]
    return headers, data

def report_site_listing(qs):
    db = get_db()
    rows = RL(db.execute('SELECT * FROM sites ORDER BY active DESC, client_name, name').fetchall())
    db.close()
    headers = ['Site','Client','Address','Default Rate','Contact Name','Contact Phone','Status']
    data = [[r['name'], r['client_name'], r['address'] or '—', r['default_rate'],
             r['contact_name'] or '—', r['contact_phone'] or '—',
             'Active' if r['active'] else 'Inactive'] for r in rows]
    return headers, data

def report_checkpoints(qs):
    where, params = [], []
    _date_where(qs, 'cs.scanned_at', where, params)
    wc = ('WHERE '+' AND '.join(where)) if where else ''
    db = get_db()
    rows = RL(db.execute(f'''
        SELECT cs.*, g.name as guard_name, s.name as site_name
        FROM checkpoint_scans cs JOIN guards g ON g.id=cs.guard_id JOIN sites s ON s.id=cs.site_id
        {wc} ORDER BY cs.scanned_at DESC
    ''', params).fetchall())
    db.close()
    headers = ['Date/Time','Guard','Site','Checkpoint','Distance (m)']
    data = [[r['scanned_at'], r['guard_name'], r['site_name'], r['checkpoint_name'] or '—',
             round(r['distance_m']) if r['distance_m'] is not None else '—'] for r in rows]
    return headers, data

def report_incidents(qs):
    where, params = [], []
    _date_where(qs, 'i.occurred_at', where, params)
    wc = ('WHERE '+' AND '.join(where)) if where else ''
    db = get_db()
    rows = RL(db.execute(f'''
        SELECT i.*, g.name as guard_name, s.name as site_name
        FROM incidents i JOIN guards g ON g.id=i.guard_id JOIN sites s ON s.id=i.site_id
        {wc} ORDER BY i.occurred_at DESC
    ''', params).fetchall())
    db.close()
    headers = ['Date/Time','Guard','Site','Type','Description','Status']
    data = [[r['occurred_at'], r['guard_name'], r['site_name'], r['type'],
             (r['description'] or ''), r['status']] for r in rows]
    return headers, data

def report_audit(qs):
    where, params = [], []
    _date_where(qs, 'created_at', where, params)
    wc = ('WHERE '+' AND '.join(where)) if where else ''
    db = get_db()
    rows = RL(db.execute(f'SELECT * FROM audit_log {wc} ORDER BY created_at DESC LIMIT 1000', params).fetchall())
    db.close()
    headers = ['Date/Time','Admin','Action','Details']
    data = [[r['created_at'], r['admin_name'] or '—', r['action'], r['details'] or ''] for r in rows]
    return headers, data

REPORTS = {
    'schedule_by_guard': {'category':'Roster Reports','title':'Schedule By Guard',
        'desc':'Generate schedule grouped by guard','fn':report_schedule_by_guard},
    'schedule_by_site': {'category':'Roster Reports','title':'Schedule By Site',
        'desc':'Generate schedule grouped by site','fn':report_schedule_by_site},
    'timesheet_approved': {'category':'Timesheet Reports','title':'Approved Timesheet',
        'desc':'Generate a listing of approved timesheets with pay details','fn':report_timesheet_approved},
    'timesheet_notes': {'category':'Timesheet Reports','title':'Timesheet With Notes',
        'desc':'Generate a listing of approved timesheets including shift notes','fn':report_timesheet_with_notes},
    'activity_slip': {'category':'Activity Reports','title':'Activity Slip',
        'desc':'Generate approved shifts with pay details','fn':report_activity_slip},
    'live_operations': {'category':'Activity Reports','title':'Live Operations Report',
        'desc':'Generate a listing of shifts in the live operations dashboard','fn':report_live_operations},
    'guard_listing': {'category':'Staff Reports','title':'Staff Listing',
        'desc':'Generate a listing of all guards','fn':report_guard_listing},
    'licence': {'category':'Staff Reports','title':'Security Licence Report',
        'desc':'Generate a report for security licences on file','fn':report_licence},
    'licenses_expiring': {'category':'Staff Reports','title':'Licences & Compliance Expiring',
        'desc':'Every guard licence or compliance item with an expiry date, soonest first','fn':report_licenses_expiring},
    'site_listing': {'category':'Site Reports','title':'Site Listing',
        'desc':'Generate a listing of all sites and their contacts','fn':report_site_listing},
    'checkpoints': {'category':'Checkpoint Reports','title':'Checkpoint Report',
        'desc':'Generate a listing of all patrol checkpoint scans','fn':report_checkpoints},
    'incidents': {'category':'Incident Reports','title':'Incident Report',
        'desc':'Generate a listing of reported incidents','fn':report_incidents},
    'invoice_report': {'category':'Invoice Reports','title':'Invoice Report',
        'desc':'Generate invoice-ready billing details, optionally filtered by client','fn':report_activity_slip},
    'audit': {'category':'Audit Reports','title':'Audit Log',
        'desc':'Generate a listing of all admin actions','fn':report_audit},
}

# ─── Server ───────────────────────────────────────────────────────────────────
# Threaded so one slow request (a big PDF/Excel export, say) doesn't stall
# every other admin and guard hitting the API at the same time — each request
# already opens its own sqlite3 connection via get_db(), so concurrent
# handling is safe as-is. The default TCP listen backlog (5) is also too
# small for a burst of near-simultaneous connections (seen locally under
# load testing as occasional connection resets), so it's raised here.
class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 128

# ─── Handler ──────────────────────────────────────────────────────────────────
class Handler(http.server.BaseHTTPRequestHandler):
    def log_request(self, code='-', size='-'):
        # BaseHTTPRequestHandler calls this from send_response() on every
        # request — a no-op here since _dispatch below already logs every
        # request once, structured, with the real status/duration/ip. Without
        # this override that line would double up on every single request.
        pass

    def log_message(self, format, *args):
        # Still reached for protocol-level failures that never make it to
        # do_GET/do_POST at all (a malformed request line, a client that
        # hangs up mid-header) — those go through log_error(), not
        # log_request(), so they'd otherwise vanish with no trace.
        try:
            logger.warning('http protocol error', extra={'extra_fields': {
                'event': 'http_protocol_error', 'message': format % args}})
        except Exception:
            pass

    def send_response(self, code, message=None):
        # Recorded so _dispatch can log the real status of every request,
        # and so it knows whether a response already started before an
        # unhandled exception hit — writing a second one would corrupt the
        # connection.
        self._response_status = code
        super().send_response(code, message)

    def _dispatch(self, method, route_fn):
        self._response_status = None
        start = time.time()
        path = urlparse(self.path).path
        try:
            route_fn()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass  # client disconnected mid-response — not a server error
        except Exception:
            logger.error(f'unhandled exception handling {method} {path}', exc_info=True,
                         extra={'extra_fields': {'event': 'unhandled_exception', 'method': method, 'path': path}})
            if self._response_status is None:
                try:
                    self.send_json({'error': 'Internal server error'}, 500)
                except Exception:
                    pass
        finally:
            logger.info('request', extra={'extra_fields': {
                'event': 'http_request', 'method': method, 'path': path,
                'status': self._response_status,
                'duration_ms': round((time.time() - start) * 1000, 1),
                'ip': self.client_ip(),
            }})

    def security_headers(self):
        # Cheap defense-in-depth that costs nothing functionally: this app has
        # no legitimate reason to be framed by another site, and browsers
        # should never guess a response's content-type from its bytes. A full
        # script-src CSP isn't attempted here — the frontend leans on inline
        # onclick= handlers throughout, so a strict CSP would break the app
        # wholesale without a much larger refactor (moving every handler to
        # addEventListener). HSTS is safe to send unconditionally since this
        # app should only ever be reached over HTTPS in production.
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')

    def send_json(self, data, status=200):
        b = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length', len(b))
        self.security_headers()
        self.end_headers(); self.wfile.write(b)

    def err(self, msg, status=400): self.send_json({'error': msg}, status)

    def read_json(self):
        n = int(self.headers.get('Content-Length', 0))
        return json.loads(self.rfile.read(n)) if n else {}

    def client_ip(self):
        # Railway (and any reverse proxy) terminates the real connection, so
        # client_address is the proxy's own address for every request — the
        # actual caller's IP is forwarded in this header instead.
        xff = self.headers.get('X-Forwarded-For')
        return xff.split(',')[0].strip() if xff else self.client_address[0]

    def get_session(self):
        return live_session(sessions, self.headers.get('X-Auth-Token',''))

    def require_admin(self, min_role=None):
        s = self.get_session()
        if not s: self.err('Unauthorized', 401); return None
        # A session pending its second factor can't touch anything else —
        # checked here, once, so every admin route is covered by construction
        # rather than needing this repeated at each call site.
        if s.get('mfa_pending'):
            self.err('Please complete two-factor verification before continuing', 403); return None
        # Client accounts are read-only, site-scoped, and never fall through to admin routes
        if s.get('role') == 'client':
            self.err('Insufficient permissions', 403); return None
        role_rank = {'viewer':0,'manager':1,'administrator':2,'superadmin':3}
        if min_role and role_rank.get(s.get('role',''),0) < role_rank.get(min_role,0):
            self.err('Insufficient permissions', 403); return None
        return s

    def require_client(self):
        s = self.get_session()
        if not s: self.err('Unauthorized', 401); return None
        if s.get('role') != 'client':
            self.err('Insufficient permissions', 403); return None
        if s.get('must_change_password'):
            self.err('Please set your password before continuing', 403); return None
        if s.get('mfa_pending'):
            self.err('Please complete two-factor verification before continuing', 403); return None
        return s

    def get_guard_session(self):
        return live_session(guard_sessions, self.headers.get('X-Auth-Token',''))

    def require_guard(self):
        gs = self.get_guard_session()
        if not gs: self.err('Unauthorized', 401); return None
        return gs

    def client_site_ids(self, admin_id):
        db = get_db()
        ids = [r['site_id'] for r in db.execute(
            'SELECT site_id FROM client_sites WHERE admin_id=?', (admin_id,)).fetchall()]
        db.close(); return ids

    def serve_file(self, path, ct):
        if not os.path.exists(path):
            self.send_response(404); self.end_headers(); return
        with open(path,'rb') as f: data = f.read()
        self.send_response(200)
        self.send_header('Content-Type', ct)
        self.send_header('Content-Length', len(data))
        self.security_headers()
        self.end_headers(); self.wfile.write(data)

    def send_download(self, data, ct, fname):
        self.send_response(200)
        self.send_header('Content-Type', ct)
        self.send_header('Content-Disposition', f'attachment; filename="{fname}"')
        self.send_header('Content-Length', len(data))
        self.security_headers()
        self.end_headers(); self.wfile.write(data)

    def do_GET(self): self._dispatch('GET', self._route_GET)

    # ── GET ────────────────────────────────────────────────────────────────────
    def _route_GET(self):
        p = urlparse(self.path); path = p.path; qs = parse_qs(p.query)

        # ── Static ──
        if path in ('/','/index.html'):
            self.serve_file(os.path.join(PUBLIC_PATH,'index.html'),'text/html'); return
        # Public licence-verification page — same SPA shell; client JS reads
        # the token out of the URL and renders a dedicated read-only view
        # instead of the login screen. No auth: this is the page a QR code
        # on a guard's badge opens for office staff or a compliance officer.
        if re.match(r'^/verify/[^/]+$', path):
            self.serve_file(os.path.join(PUBLIC_PATH,'index.html'),'text/html'); return
        # Public job-application page — same SPA shell, no auth. Anyone with
        # this link (shared on a job ad) can apply; nothing here requires an
        # account or reveals anything about the roster.
        if path == '/apply':
            self.serve_file(os.path.join(PUBLIC_PATH,'index.html'),'text/html'); return
        # Public Privacy Policy — same SPA shell, no auth, linked from the
        # /apply collection notice and the Guard Portal.
        if path == '/privacy':
            self.serve_file(os.path.join(PUBLIC_PATH,'index.html'),'text/html'); return
        if path == '/manifest.json':
            self.serve_file(os.path.join(PUBLIC_PATH,'manifest.json'),'application/manifest+json'); return
        if path == '/sw.js':
            self.serve_file(os.path.join(PUBLIC_PATH,'sw.js'),'application/javascript'); return
        if path == '/img/login-hero.jpg':
            self.serve_file(os.path.join(PUBLIC_PATH,'img','login-hero.jpg'),'image/jpeg'); return
        if path == '/icon.svg':
            svg = '''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
<defs>
<linearGradient id="bg" x1="0" y1="0" x2="512" y2="512" gradientUnits="userSpaceOnUse">
<stop offset="0" stop-color="#1e2c4d"/><stop offset="1" stop-color="#0b1220"/>
</linearGradient>
<linearGradient id="gold" x1="256" y1="78" x2="256" y2="440" gradientUnits="userSpaceOnUse">
<stop offset="0" stop-color="#e8c76a"/><stop offset="1" stop-color="#a8863a"/>
</linearGradient>
</defs>
<rect width="512" height="512" rx="104" fill="url(#bg)"/>
<path d="M150 86 L362 86 Q382 86 382 106 L382 250 Q382 366 256 440 Q130 366 130 250 L130 106 Q130 86 150 86 Z"
      fill="rgba(201,168,76,.08)" stroke="url(#gold)" stroke-width="9"/>
<text x="256" y="308" font-family="Georgia,'Times New Roman',serif" font-weight="700" font-size="176" fill="url(#gold)" text-anchor="middle">B</text>
<text x="256" y="480" font-family="Arial,Helvetica,sans-serif" font-weight="600" font-size="27" letter-spacing="8" fill="rgba(255,255,255,.5)" text-anchor="middle">SECURITY</text>
</svg>'''
            b = svg.encode()
            self.send_response(200); self.send_header('Content-Type','image/svg+xml')
            self.send_header('Content-Length',len(b)); self.end_headers(); self.wfile.write(b); return
        if path.startswith('/uploads/'):
            fname = os.path.basename(path); fpath = os.path.join(UPLOADS_PATH,fname)
            ext = fname.rsplit('.',1)[-1].lower() if '.' in fname else 'jpg'
            ct  = {'jpg':'image/jpeg','jpeg':'image/jpeg','png':'image/png',
                   'gif':'image/gif','webp':'image/webp','pdf':'application/pdf',
                   'doc':'application/msword',
                   'docx':'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
                   }.get(ext,'application/octet-stream')
            self.serve_file(fpath, ct); return
        if path == '/logo':
            for ext in ['png','jpg','jpeg','gif','webp','svg']:
                fp = os.path.join(UPLOADS_PATH,f'company_logo.{ext}')
                if os.path.exists(fp):
                    ct = {'png':'image/png','jpg':'image/jpeg','jpeg':'image/jpeg',
                          'gif':'image/gif','webp':'image/webp','svg':'image/svg+xml'}.get(ext)
                    self.serve_file(fp, ct); return
            self.send_response(404); self.end_headers(); return

        # ── API ──
        if path == '/api/config':
            self.send_json({'company_name': COMPANY_NAME}); return

        # Public licence-verification lookup for the QR code on a guard's ID
        # card. Deliberately unauthenticated (office staff and visiting
        # compliance officers have no login), and deliberately narrow: only
        # the fields relevant to confirming who's standing in front of you
        # and whether their licence is current — nothing else on the guard
        # record (phone, next of kin, notes, etc.) is exposed here.
        m = re.match(r'^/api/verify/([^/]+)$', path)
        if m:
            db = get_db()
            g = R(db.execute('SELECT * FROM guards WHERE public_verify_token=?', (m.group(1),)).fetchone())
            db.close()
            if not g: self.err('Not found', 404); return
            self.send_json({
                'name': g['name'],
                'photo_url': f"/uploads/{g['photo_filename']}" if g.get('photo_filename') else None,
                'active': bool(g['active']),
                'employee_no': g.get('employee_no') or None,
                'licence_no': g.get('license_number') or None,
                'licence_class': g.get('license_class') or None,
                'licence_state': g.get('license_state') or None,
                'licence_expiry': g.get('license_expiry') or None,
                'verified_at': g.get('license_verified_at') or None,
                'verified_by': g.get('license_verified_by') or None,
            }); return

        if path == '/api/guards':
            db = get_db()
            self.send_json(no_secrets_list(RL(db.execute('SELECT * FROM guards WHERE active=1 ORDER BY name').fetchall())))
            db.close(); return

        if path == '/api/sites':
            db = get_db()
            self.send_json(RL(db.execute('SELECT * FROM sites WHERE active=1 ORDER BY client_name,name').fetchall()))
            db.close(); return

        if path == '/api/checkpoints':
            site_id = qs.get('site_id',[None])[0]
            if not site_id: self.err('site_id required'); return
            db = get_db()
            self.send_json(RL(db.execute(
                'SELECT * FROM checkpoints WHERE site_id=? AND active=1 ORDER BY sort_order, name',
                (site_id,)).fetchall()))
            db.close(); return

        # ── Client portal (read-only, site-scoped) ──
        if path == '/api/client/me':
            s3 = self.require_client()
            if s3 is None: return
            sites = RL(get_db().execute('''
                SELECT s.* FROM sites s JOIN client_sites cs ON cs.site_id=s.id
                WHERE cs.admin_id=? ORDER BY s.name''', (s3['admin_id'],)).fetchall())
            self.send_json({'id':s3['admin_id'],'name':s3['name'],'email':s3['email'],'sites':sites}); return

        if path == '/api/client/activity':
            s3 = self.require_client()
            if s3 is None: return
            site_ids = self.client_site_ids(s3['admin_id'])
            if not site_ids: self.send_json([]); return
            ph = ','.join('?'*len(site_ids))
            db = get_db()
            scans = RL(db.execute(f'''
                SELECT 'checkpoint' as kind, cs.scanned_at as at, cs.checkpoint_name as label,
                       g.name as guard_name, s.name as site_name, cs.distance_m
                FROM checkpoint_scans cs
                JOIN guards g ON g.id=cs.guard_id
                JOIN sites s ON s.id=cs.site_id
                WHERE cs.site_id IN ({ph}) ORDER BY cs.scanned_at DESC LIMIT 100''', site_ids).fetchall())
            incidents = RL(db.execute(f'''
                SELECT 'incident' as kind, i.occurred_at as at, i.type as label,
                       g.name as guard_name, s.name as site_name, i.status
                FROM incidents i
                JOIN guards g ON g.id=i.guard_id
                JOIN sites s ON s.id=i.site_id
                WHERE i.site_id IN ({ph}) ORDER BY i.occurred_at DESC LIMIT 100''', site_ids).fetchall())
            db.close()
            feed = sorted(scans+incidents, key=lambda r:r['at'], reverse=True)[:100]
            self.send_json(feed); return

        if path == '/api/client/guards':
            s3 = self.require_client()
            if s3 is None: return
            site_ids = self.client_site_ids(s3['admin_id'])
            if not site_ids: self.send_json([]); return
            ph = ','.join('?'*len(site_ids))
            db = get_db()
            # Only guards who've actually worked (or are scheduled at) one of this
            # client's sites in the last 90 days — never the full company roster.
            # Deliberately excludes phone/email/notes/base_rate: a client seeing who
            # is protecting their site is reasonable, but direct contact details and
            # pay data are not this endpoint's business to leak.
            rows = RL(db.execute(f'''
                SELECT g.id as guard_id, g.name, g.license_number, s.id as site_id, s.name as site_name,
                       MAX(sh.shift_date) as last_shift_date,
                       MIN(CASE WHEN sh.shift_date >= date('now') THEN sh.shift_date END) as next_shift_date,
                       MAX(CASE WHEN sh.clock_in_at IS NOT NULL AND sh.clock_out_at IS NULL THEN 1 ELSE 0 END) as on_site_now
                FROM shifts sh
                JOIN guards g ON g.id=sh.guard_id
                JOIN sites s ON s.id=sh.site_id
                WHERE sh.site_id IN ({ph}) AND sh.cancelled=0 AND g.active=1
                  AND sh.shift_date >= date('now','-90 days')
                GROUP BY g.id, s.id
                ORDER BY on_site_now DESC, s.name, g.name''', site_ids).fetchall())
            db.close(); self.send_json(rows); return

        if path == '/api/client/schedule':
            s3 = self.require_client()
            if s3 is None: return
            site_ids = self.client_site_ids(s3['admin_id'])
            if not site_ids: self.send_json([]); return
            ph = ','.join('?'*len(site_ids))
            db = get_db()
            # Upcoming rostered shifts at this client's own site(s) only — same
            # guard-facing fields as /api/client/guards (no rate/contact info).
            rows = RL(db.execute(f'''
                SELECT sh.shift_date, sh.start_time, sh.end_time, sh.position,
                       g.name as guard_name, s.name as site_name
                FROM shifts sh
                JOIN guards g ON g.id=sh.guard_id
                JOIN sites s ON s.id=sh.site_id
                WHERE sh.site_id IN ({ph}) AND sh.cancelled=0 AND g.active=1
                  AND sh.shift_date >= date('now')
                ORDER BY sh.shift_date, sh.start_time LIMIT 200''', site_ids).fetchall())
            db.close(); self.send_json(rows); return

        if path == '/api/client/incidents':
            s3 = self.require_client()
            if s3 is None: return
            site_ids = self.client_site_ids(s3['admin_id'])
            if not site_ids: self.send_json([]); return
            ph = ','.join('?'*len(site_ids))
            db = get_db()
            rows = RL(db.execute(f'''
                SELECT i.*, g.name as guard_name, s.name as site_name
                FROM incidents i JOIN guards g ON g.id=i.guard_id JOIN sites s ON s.id=i.site_id
                WHERE i.site_id IN ({ph}) ORDER BY i.occurred_at DESC''', site_ids).fetchall())
            db.close(); self.send_json(rows); return

        # ── Client portal: self-service site & shift management ──────────────
        if path == '/api/client/site-guards':
            s3 = self.require_client()
            if s3 is None: return
            site_id = qs.get('site_id',[None])[0]
            if not site_id or site_id not in self.client_site_ids(s3['admin_id']):
                self.err('Not your site', 403); return
            db = get_db()
            rows = client_eligible_guards(db, site_id)
            db.close(); self.send_json(rows); return

        if path == '/api/client/site-shifts':
            s3 = self.require_client()
            if s3 is None: return
            site_id = qs.get('site_id',[None])[0]
            if not site_id or site_id not in self.client_site_ids(s3['admin_id']):
                self.err('Not your site', 403); return
            db = get_db()
            rows = RL(db.execute('''
                SELECT sh.*, g.name as guard_name FROM shifts sh JOIN guards g ON g.id=sh.guard_id
                WHERE sh.site_id=? AND sh.cancelled=0 AND sh.shift_date >= date('now','-7 days')
                ORDER BY sh.shift_date, sh.start_time''', (site_id,)).fetchall())
            db.close()
            self.send_json(with_shift_status(rows)); return

        if path == '/api/client/submissions':
            s3 = self.require_client()
            if s3 is None: return
            site_ids = self.client_site_ids(s3['admin_id'])
            if not site_ids: self.send_json([]); return
            ph = ','.join('?'*len(site_ids))
            db = get_db()
            rows = RL(db.execute(f'''
                SELECT sub.shift_date, sub.start_time, sub.end_time, sub.total_hours, sub.status,
                       sub.location_verified, g.name as guard_name, s.name as site_name
                FROM submissions sub JOIN guards g ON g.id=sub.guard_id JOIN sites s ON s.id=sub.site_id
                WHERE sub.site_id IN ({ph}) AND sub.status='approved'
                ORDER BY sub.shift_date DESC LIMIT 200''', site_ids).fetchall())
            db.close(); self.send_json(rows); return

        # /api/me is available to any authenticated role, including 'client'
        if path == '/api/me':
            s0 = self.get_session()
            if not s0: self.err('Unauthorized', 401); return
            self.send_json({'id':s0['admin_id'],'name':s0['name'],'email':s0['email'],'role':s0['role'],
                            'must_change_password': s0.get('must_change_password', False),
                            'mfa_pending': s0.get('mfa_pending', False)}); return

        # Available even mid-forced-password-change, like /api/me for admins.
        # Doubles as the Digital ID card's one-call data source: licence/
        # emergency-contact fields, active + next shift, and the record
        # counters, all folded in here rather than a second endpoint — the
        # ID tab wants exactly what a guard checking their own status wants.
        if path == '/api/guard/me':
            gs0 = self.get_guard_session()
            if not gs0: self.err('Unauthorized', 401); return
            db = get_db()
            g = R(db.execute('SELECT * FROM guards WHERE id=?', (gs0['guard_id'],)).fetchone())
            if not g: db.close(); self.err('Guard not found', 404); return
            resp = {
                'id': gs0['guard_id'], 'name': gs0['name'], 'email': gs0['email'],
                'must_change_password': gs0.get('must_change_password', False),
                'photo_filename': g['photo_filename'],
                'photo_url': f"/uploads/{g['photo_filename']}" if g['photo_filename'] else None,
            }
            if not gs0.get('must_change_password'):
                today = datetime.now().strftime('%Y-%m-%d')
                now_hm = datetime.now().strftime('%H:%M')
                active = R(db.execute('''
                    SELECT sh.*, s.name as site_name FROM shifts sh JOIN sites s ON s.id=sh.site_id
                    WHERE sh.guard_id=? AND sh.clock_in_at IS NOT NULL AND sh.clock_out_at IS NULL AND sh.cancelled=0
                    ORDER BY sh.clock_in_at DESC LIMIT 1''', (gs0['guard_id'],)).fetchone())
                nxt = R(db.execute('''
                    SELECT sh.*, s.name as site_name FROM shifts sh JOIN sites s ON s.id=sh.site_id
                    WHERE sh.guard_id=? AND sh.published=1 AND sh.cancelled=0 AND sh.clock_in_at IS NULL
                      AND (sh.shift_date > ? OR (sh.shift_date = ? AND sh.end_time > ?))
                    ORDER BY sh.shift_date, sh.start_time LIMIT 1''', (gs0['guard_id'], today, today, now_hm)).fetchone()
                    )
                fa = R(db.execute('''
                    SELECT gc.expiry_date FROM guard_compliance gc JOIN compliance_items ci ON ci.id=gc.item_id
                    WHERE gc.guard_id=? AND ci.name='First Aid Certificate' AND gc.checked=1''',
                    (gs0['guard_id'],)).fetchone())
                first_aid_current = bool(fa) and (not fa['expiry_date'] or fa['expiry_date'] >= today)
                kb = R(db.execute("SELECT value FROM bot_knowledge_base WHERE key='contact_office_phone'").fetchone())

                # On-time streak: consecutive most-recent completed shifts
                # clocked in at or before 5 minutes past the scheduled start,
                # most recent first; best_streak is the longest such run in
                # the same history, for the "N more to beat your best" nudge.
                completed = RL(db.execute('''
                    SELECT shift_date, start_time, clock_in_at FROM shifts
                    WHERE guard_id=? AND clock_in_at IS NOT NULL AND clock_out_at IS NOT NULL AND cancelled=0
                    ORDER BY shift_date DESC, start_time DESC LIMIT 60''', (gs0['guard_id'],)).fetchall())
                def is_ontime(row):
                    try:
                        sched = datetime.strptime(row['shift_date']+' '+row['start_time'], '%Y-%m-%d %H:%M')
                        return (datetime.fromisoformat(row['clock_in_at']) - sched).total_seconds() <= 5*60
                    except (ValueError, TypeError):
                        return False
                streak = 0
                for row in completed:
                    if is_ontime(row): streak += 1
                    else: break
                best = cur = 0
                for row in reversed(completed):
                    if is_ontime(row): cur += 1; best = max(best, cur)
                    else: cur = 0
                patrols = db.execute('SELECT COUNT(*) FROM checkpoint_scans WHERE guard_id=?', (gs0['guard_id'],)).fetchone()[0]
                reports = db.execute('SELECT COUNT(*) FROM incidents WHERE guard_id=?', (gs0['guard_id'],)).fetchone()[0]

                resp.update({
                    'position': 'Security Officer',
                    'employee_no': g['employee_no'] or None,
                    'licence_no': g['license_number'] or None,
                    'licence_class': g['license_class'] or None,
                    'licence_expiry': g['license_expiry'] or None,
                    'licence_expiry_days': (datetime.strptime(g['license_expiry'], '%Y-%m-%d') - datetime.now()).days
                                            if g['license_expiry'] else None,
                    'first_aid_current': first_aid_current,
                    # No photo-approval workflow exists in this app — an
                    # uploaded photo is usable immediately, same as today.
                    'photo_approved': True,
                    'control_room_phone': (kb['value'] if kb and kb['value'] else None),
                    'next_of_kin': (f"{g['next_of_kin_name']} · {g['next_of_kin_phone']}"
                                    if (g['next_of_kin_name'] or g['next_of_kin_phone']) else None),
                    'blood_type': g['blood_type'] or None,
                    'access_level': g['access_level'] or None,
                    'active_shift': active,
                    'next_shift': ({'site_name': nxt['site_name'], 'start_time': nxt['start_time'],
                                     'end_time': nxt['end_time']} if nxt else None),
                    'record': {'on_time_streak': streak, 'best_streak': best, 'patrols': patrols, 'reports': reports},
                })
            db.close()
            self.send_json(resp); return

        # Any logged-in admin, client or guard can read which flags are on
        # for THEM — this is what frontend code calls to decide whether to
        # render a feature that's mid-rollout, without needing a new
        # backend endpoint per flag. Deliberately ahead of both the guard
        # block and the "Admin-only below" gate further down, since it must
        # serve either kind of session, not just one.
        if path == '/api/feature-flags/mine':
            s = self.get_session() or self.get_guard_session()
            if not s: self.err('Unauthorized', 401); return
            subject_id = s.get('admin_id') or s.get('guard_id')
            db = get_db()
            keys = [r['key'] for r in db.execute('SELECT key FROM feature_flags').fetchall()]
            flags = {k: flag_enabled(db, k, subject_id) for k in keys}
            db.close()
            self.send_json(flags); return

        # ── Guard-authenticated: every /api/guard/* GET route lives inside this
        # block so a request for anything else (admin routes included) skips
        # it entirely rather than being incorrectly gated by require_guard() ──
        if path.startswith('/api/guard/'):
            gsx = self.require_guard()
            if gsx is None: return
            if gsx.get('must_change_password'):
                self.err('Please set your password before continuing', 403); return

            if path == '/api/guard/shifts':
                db = get_db()
                rows = RL(db.execute('''
                    SELECT sh.*, s.name as site_name, s.client_name, s.address,
                           s.lat as site_lat, s.lng as site_lng, s.geofence_radius
                    FROM shifts sh
                    JOIN sites s ON s.id=sh.site_id
                    WHERE sh.guard_id=? AND sh.shift_date >= date('now','-1 day')
                          AND sh.cancelled=0 AND sh.published=1
                    ORDER BY sh.shift_date ASC, sh.start_time ASC LIMIT 30
                ''', (gsx['guard_id'],)).fetchall())
                db.close(); self.send_json(with_shift_status(rows)); return

            if path == '/api/guard/submissions':
                db = get_db()
                rows = RL(db.execute('''
                    SELECT sub.shift_date, sub.start_time, sub.end_time, sub.total_hours,
                           sub.status, sub.submitted_at, s.name as site_name, s.client_name
                    FROM submissions sub
                    JOIN sites s ON s.id=sub.site_id
                    WHERE sub.guard_id=?
                    ORDER BY sub.submitted_at DESC LIMIT 8
                ''', (gsx['guard_id'],)).fetchall())
                db.close(); self.send_json(rows); return

            # A guard's own pay history — the same submissions/rates join the
            # admin invoice view uses, scoped to this guard and with a
            # "this fortnight" rollup for the Pay tab's hero numbers.
            if path == '/api/guard/pay':
                db = get_db()
                rows = RL(db.execute('''
                    SELECT sub.id, sub.shift_date, sub.start_time, sub.end_time, sub.total_hours,
                           sub.status, sub.submitted_at, s.name as site_name,
                           COALESCE(r.rate, g.base_rate) as rate
                    FROM submissions sub
                    JOIN sites s ON s.id=sub.site_id
                    JOIN guards g ON g.id=sub.guard_id
                    LEFT JOIN rates r ON r.guard_id=sub.guard_id AND r.site_id=sub.site_id
                    WHERE sub.guard_id=? AND sub.shift_date >= date('now','-90 days')
                    ORDER BY sub.shift_date DESC, sub.start_time DESC LIMIT 60
                ''', (gsx['guard_id'],)).fetchall())
                db.close()
                for r in rows:
                    r['amount'] = round(r['total_hours'] * r['rate'], 2)
                fortnight_from = (datetime.now() - timedelta(days=14)).strftime('%Y-%m-%d')
                fortnight = [r for r in rows if r['shift_date'] >= fortnight_from]
                self.send_json({
                    'hero_total': round(sum(r['amount'] for r in fortnight), 2),
                    'hero_hours': round(sum(r['total_hours'] for r in fortnight), 2),
                    'hero_shifts': len(fortnight),
                    'pills': {
                        'approved': sum(1 for r in rows if r['status']=='approved'),
                        'pending':  sum(1 for r in rows if r['status']=='pending'),
                        'rejected': sum(1 for r in rows if r['status']=='rejected'),
                    },
                    'rows': rows,
                }); return

            # Active policies this guard can see, each flagged with whether
            # they've already signed it — drives both the Policies list in
            # the ID tab and the pre-clock-in gate on the Shift tab. The
            # actual enforcement lives in the clock-in endpoint; this is just
            # what the guard reads before they get there.
            if path == '/api/guard/policies':
                db = get_db()
                rows = RL(db.execute('SELECT * FROM policies WHERE active=1 ORDER BY mandatory DESC, created_at').fetchall())
                signed = {r['policy_id']: r['signed_at'] for r in db.execute(
                    'SELECT policy_id,signed_at FROM policy_signatures WHERE guard_id=?',
                    (gsx['guard_id'],)).fetchall()}
                db.close()
                for p in rows:
                    p['signed'] = p['id'] in signed
                    p['signed_at'] = signed.get(p['id'])
                    p['file_url'] = f"/uploads/{p['file_filename']}" if p['file_filename'] else None
                self.send_json(rows); return

            # Previous guard's clock-out notes for this shift's site — the app
            # already collects these (co-notes) but never surfaces them to
            # anyone; this is the only new query the handover card needs.
            if path == '/api/guard/handover':
                shift_id = (qs.get('shift_id') or [None])[0]
                if not shift_id: self.send_json(None); return
                db = get_db()
                sh = R(db.execute('SELECT site_id FROM shifts WHERE id=? AND guard_id=?',
                                   (shift_id, gsx['guard_id'])).fetchone())
                if not sh: db.close(); self.send_json(None); return
                prev = R(db.execute('''
                    SELECT sub.notes, g.name as guard_name, sh2.clock_out_at
                    FROM shifts sh2
                    JOIN guards g ON g.id=sh2.guard_id
                    LEFT JOIN submissions sub ON sub.id=sh2.submission_id
                    WHERE sh2.site_id=? AND sh2.clock_out_at IS NOT NULL AND sh2.id!=?
                    ORDER BY sh2.clock_out_at DESC LIMIT 1
                ''', (sh['site_id'], shift_id)).fetchone())
                db.close()
                if not prev or not (prev['notes'] or '').strip():
                    self.send_json(None); return
                self.send_json({'notes': prev['notes'], 'guard_name': prev['guard_name'], 'at': prev['clock_out_at']})
                return

            if path == '/api/guard/incidents':
                db = get_db()
                rows = RL(db.execute('''
                    SELECT i.*, s.name as site_name
                    FROM incidents i JOIN sites s ON s.id=i.site_id
                    WHERE i.guard_id=? ORDER BY i.occurred_at DESC LIMIT 20
                ''', (gsx['guard_id'],)).fetchall())
                db.close(); self.send_json(rows); return

            # Own availability for a date range — mirrors the old no-auth version,
            # just scoped to the session's guard_id instead of a client-supplied one.
            if path == '/api/guard/availability':
                date_from = qs.get('date_from',[None])[0]
                date_to   = qs.get('date_to',[None])[0]
                if not date_from or not date_to:
                    self.err('date_from and date_to required'); return
                db = get_db()
                guard = R(db.execute('SELECT availability_confirmed_at FROM guards WHERE id=?',
                                     (gsx['guard_id'],)).fetchone())
                leave = RL(db.execute('''SELECT * FROM guard_leave WHERE guard_id=?
                                         AND start_date<=? AND end_date>=?
                                         ORDER BY start_date''',
                                      (gsx['guard_id'], date_to, date_from)).fetchall())
                db.close()
                self.send_json({'confirmed_at': guard['availability_confirmed_at'] if guard else None,
                                'leave': leave}); return

            if path == '/api/guard/leave':
                db = get_db()
                today = datetime.now().strftime('%Y-%m-%d')
                rows = RL(db.execute('''SELECT * FROM guard_leave WHERE guard_id=? AND end_date>=?
                                        ORDER BY start_date''', (gsx['guard_id'], today)).fetchall())
                db.close()
                self.send_json(rows); return

            if path == '/api/guard/messages':
                db = get_db()
                # "Clear Chat" hides history from the guard's own view without
                # deleting it — admins still see everything via /api/messages.
                cutoff = R(db.execute('SELECT messages_cleared_before FROM guards WHERE id=?',
                                      (gsx['guard_id'],)).fetchone())
                cutoff = cutoff['messages_cleared_before'] if cutoff else None
                if cutoff:
                    rows = RL(db.execute(
                        'SELECT * FROM messages WHERE guard_id=? AND created_at>? ORDER BY created_at ASC',
                        (gsx['guard_id'], cutoff)).fetchall())
                else:
                    rows = RL(db.execute(
                        'SELECT * FROM messages WHERE guard_id=? ORDER BY created_at ASC', (gsx['guard_id'],)).fetchall())
                db.close(); self.send_json(rows); return

            if path == '/api/guard/query-status':
                db = get_db()
                row = R(db.execute('SELECT status, updated_at, ticket_number, category FROM guard_query_status WHERE guard_id=?',
                                   (gsx['guard_id'],)).fetchone())
                db.close(); self.send_json(row or {'status': None}); return

            # Read-only view of the bot knowledge base for the guard-side ticket
            # wizard's "Quick Info" panel — same table PR #35's admin screen
            # edits, just flattened to a plain key/value map (the guard side has
            # no use for the section/label metadata that screen renders with).
            if path == '/api/guard/bot-kb':
                db = get_db()
                rows = {r['key']: r['value'] for r in db.execute('SELECT key,value FROM bot_knowledge_base').fetchall()}
                db.close(); self.send_json(rows); return

            # Guard-facing FAQ browser — same table the admin FAQ screen and the
            # reactive keyword auto-reply on POST /api/guard/messages both use,
            # but here a guard can search/browse every answer directly instead
            # of only getting one when their own wording happens to match a
            # keyword.
            if path == '/api/guard/faqs':
                db = get_db()
                rows = RL(db.execute(
                    'SELECT id,question,answer FROM faqs WHERE active=1 ORDER BY sort_order').fetchall())
                db.close(); self.send_json(rows); return

            # Self-service access to every personal record this app holds about
            # the requesting guard — the Privacy Act's APP 12 access right, and
            # (for the health-adjacent fields like blood_type) the Health
            # Records Act 2001 (Vic) individual right of access, both apply
            # regardless of the employee-records exemption that covers most of
            # the rest of this data. No admin approval needed: it's their own
            # data, about themselves.
            if path == '/api/guard/my-data':
                gid = gsx['guard_id']
                db = get_db()
                profile = no_secrets(R(db.execute('SELECT * FROM guards WHERE id=?', (gid,)).fetchone()))
                data = {
                    'profile': profile,
                    'shifts': RL(db.execute('''SELECT site_id,shift_date,start_time,end_time,position,
                        clock_in_at,clock_in_lat,clock_in_lng,clock_out_at,clock_out_lat,clock_out_lng,cancelled
                        FROM shifts WHERE guard_id=?''', (gid,)).fetchall()),
                    'submissions': RL(db.execute(
                        'SELECT site_id,shift_date,start_time,end_time,total_hours,notes,lat,lng,location_verified,status,submitted_at FROM submissions WHERE guard_id=?', (gid,)).fetchall()),
                    'incidents': RL(db.execute(
                        'SELECT site_id,type,description,lat,lng,status,occurred_at FROM incidents WHERE guard_id=?', (gid,)).fetchall()),
                    'leave': RL(db.execute(
                        'SELECT leave_type,start_date,end_date,notes FROM guard_leave WHERE guard_id=?', (gid,)).fetchall()),
                    'policy_signatures': RL(db.execute(
                        'SELECT policy_id,signed_name,signed_at FROM policy_signatures WHERE guard_id=?', (gid,)).fetchall()),
                    'messages': RL(db.execute(
                        'SELECT sender,body,created_at FROM messages WHERE guard_id=?', (gid,)).fetchall()),
                    'compliance': RL(db.execute(
                        'SELECT item_id,checked,reference_no,expiry_date FROM guard_compliance WHERE guard_id=?', (gid,)).fetchall()),
                    # Internal performance/conduct notes are deliberately excluded —
                    # never guard-visible anywhere else in this app either, per
                    # the rating system's own design (a rating is a management
                    # tool, not something shown to the person it's about).
                }
                db.close()
                self.send_json(data); return

            if path == '/api/guard/compliance':
                db = get_db()
                rows = RL(db.execute('''
                    SELECT ci.id as item_id, ci.name,
                           COALESCE(gc.checked,0) as checked, COALESCE(gc.reference_no,'') as reference_no,
                           gc.expiry_date, COALESCE(gc.reminder_days,60) as reminder_days,
                           COALESCE(gc.critical,0) as critical,
                           COALESCE(gc.show_to_customer,0) as show_to_customer
                    FROM compliance_items ci
                    LEFT JOIN guard_compliance gc ON gc.item_id=ci.id AND gc.guard_id=?
                    ORDER BY ci.sort_order
                ''', (gsx['guard_id'],)).fetchall())
                db.close(); self.send_json(rows); return

            if path == '/api/guard/reminders':
                db = get_db()
                rows = RL(db.execute(
                    "SELECT * FROM reminders WHERE guard_id=? AND seen_at IS NULL ORDER BY created_at DESC",
                    (gsx['guard_id'],)).fetchall())
                db.close(); self.send_json(rows); return

            if path == '/api/guard/push/vapid-key':
                _, pub_key = get_vapid_keys()
                self.send_json({'enabled': PYWEBPUSH_OK and pub_key is not None, 'public_key': pub_key}); return

            self.send_response(404); self.end_headers(); return

        # ── Admin-only below ──
        s = self.require_admin()
        if s is None: return

        # Block must_change_password sessions from all other admin GET endpoints
        if s.get('must_change_password'):
            self.err('Please set your password before continuing', 403); return

        if path == '/api/mfa/status':
            db = get_db()
            row = R(db.execute('SELECT mfa_enabled FROM admins WHERE id=?', (s['admin_id'],)).fetchone())
            db.close(); self.send_json({'enabled': bool(row and row.get('mfa_enabled'))}); return

        if path == '/api/guards/all':
            db = get_db()
            rows = no_secrets_list(RL(db.execute('SELECT * FROM guards ORDER BY active DESC, name').fetchall()))
            db.close(); self.send_json(rows); return

        # Roster-hygiene audit: active guards who've genuinely worked this
        # client before (so this never flags someone unrelated to them) but
        # haven't completed a shift there in the cutoff window — and, so a
        # guard who's simply busy elsewhere isn't swept up with them, have no
        # recent completed shift for any OTHER client either. "Worked" means
        # an actual clock-out, not just a scheduled/missed shift.
        if path == '/api/guards/client-inactivity-report':
            s2 = self.require_admin('manager')
            if not s2: return
            client_name = qs.get('client_name', [''])[0].strip()
            if not client_name: self.err('client_name required'); return
            try: weeks = int(qs.get('weeks', ['8'])[0])
            except ValueError: weeks = 8
            weeks = max(1, min(52, weeks))
            cutoff = (datetime.now() - timedelta(weeks=weeks)).strftime('%Y-%m-%d')
            db = get_db()
            rows = RL(db.execute('''
                SELECT g.id, g.name, g.email, g.phone,
                       MAX(CASE WHEN s.client_name=? THEN sh.shift_date END) as last_client_date,
                       MAX(CASE WHEN s.client_name!=? THEN sh.shift_date END) as last_other_date,
                       COUNT(CASE WHEN s.client_name=? THEN 1 END) as client_shifts_worked
                FROM guards g
                JOIN shifts sh ON sh.guard_id=g.id AND sh.cancelled=0 AND sh.clock_out_at IS NOT NULL
                JOIN sites s ON s.id=sh.site_id
                WHERE g.active=1
                GROUP BY g.id
                HAVING client_shifts_worked > 0
                   AND (last_client_date IS NULL OR last_client_date < ?)
                   AND (last_other_date IS NULL OR last_other_date < ?)
                ORDER BY last_client_date
            ''', (client_name, client_name, client_name, cutoff, cutoff)).fetchall())
            db.close(); self.send_json(rows); return

        m = re.match(r'^/api/guards/([^/]+)/site-prefs$', path)
        if m:
            db = get_db()
            rows = RL(db.execute('SELECT site_id, pref FROM guard_site_prefs WHERE guard_id=?',
                                  (m.group(1),)).fetchall())
            db.close(); self.send_json(rows); return

        m = re.match(r'^/api/guards/([^/]+)/compliance$', path)
        if m:
            db = get_db()
            rows = RL(db.execute('''
                SELECT ci.id as item_id, ci.name,
                       COALESCE(gc.checked,0) as checked, COALESCE(gc.reference_no,'') as reference_no,
                       gc.expiry_date, COALESCE(gc.reminder_days,60) as reminder_days,
                       COALESCE(gc.critical,0) as critical, gc.file_filename,
                       COALESCE(gc.show_to_customer,0) as show_to_customer
                FROM compliance_items ci
                LEFT JOIN guard_compliance gc ON gc.item_id=ci.id AND gc.guard_id=?
                ORDER BY ci.sort_order
            ''', (m.group(1),)).fetchall())
            db.close(); self.send_json(rows); return

        m = re.match(r'^/api/guards/([^/]+)/leave$', path)
        if m:
            db = get_db()
            rows = RL(db.execute('SELECT * FROM guard_leave WHERE guard_id=? ORDER BY start_date DESC',
                                  (m.group(1),)).fetchall())
            db.close(); self.send_json(rows); return

        if path == '/api/leave':
            # All guards' leave overlapping a date range — used by the weekly
            # availability view. Without a range, returns everything.
            date_from = qs.get('date_from',[None])[0]
            date_to   = qs.get('date_to',[None])[0]
            where, params = [], []
            if date_to:   where.append('gl.start_date<=?'); params.append(date_to)
            if date_from: where.append('gl.end_date>=?');   params.append(date_from)
            wc = ('WHERE '+' AND '.join(where)) if where else ''
            db = get_db()
            rows = RL(db.execute(f'''
                SELECT gl.*, g.name as guard_name
                FROM guard_leave gl JOIN guards g ON g.id=gl.guard_id
                {wc} ORDER BY gl.start_date
            ''', params).fetchall())
            db.close(); self.send_json(rows); return

        if path == '/api/dashboard':
            db = get_db()
            # No background scheduler in this app (single long-lived process,
            # no cron) — piggyback the expiry check on dashboard loads instead,
            # throttled so a busy admin doesn't rescan on every click. It also
            # runs once at every server startup (see init_db), so an expiring
            # licence is caught within a day either way.
            global _last_expiry_check
            if time.time() - _last_expiry_check > 6*3600:
                check_expiry_reminders(db)
                _last_expiry_check = time.time()
            today = datetime.now().strftime('%Y-%m-%d')
            month_start = datetime.now().strftime('%Y-%m-01')
            pending  = db.execute("SELECT COUNT(*) FROM submissions WHERE status='pending'").fetchone()[0]
            approved_today = db.execute("SELECT COUNT(*) FROM submissions WHERE status='approved' AND DATE(reviewed_at)=?", (today,)).fetchone()[0]
            total_guards = db.execute("SELECT COUNT(*) FROM guards WHERE active=1").fetchone()[0]
            total_sites  = db.execute("SELECT COUNT(*) FROM sites WHERE active=1").fetchone()[0]
            rev_row = db.execute('''
                SELECT COALESCE(SUM(sub.total_hours * COALESCE(r.rate, g.base_rate)),0)
                FROM submissions sub
                JOIN guards g ON g.id=sub.guard_id
                LEFT JOIN rates r ON r.guard_id=sub.guard_id AND r.site_id=sub.site_id
                WHERE sub.status='approved' AND sub.shift_date >= ?
            ''', (month_start,)).fetchone()[0]
            recent = RL(db.execute('''
                SELECT sub.id, sub.shift_date, sub.total_hours, sub.status, sub.submitted_at,
                       g.name as guard_name, s.name as site_name, s.client_name
                FROM submissions sub
                JOIN guards g ON g.id=sub.guard_id
                JOIN sites  s ON s.id=sub.site_id
                ORDER BY sub.submitted_at DESC LIMIT 15
            ''').fetchall())
            expiring = expiring_items(db, within_days=30)
            db.close()
            self.send_json({'pending': pending, 'approved_today': approved_today,
                            'total_guards': total_guards, 'total_sites': total_sites,
                            'revenue_month': round(rev_row, 2), 'recent': recent,
                            'expiring_licenses': expiring}); return

        if path == '/api/dashboard/trends':
            # Weekly buckets (Monday-start) for the dashboard's trend charts.
            # Revenue/hours use the exact same approved-submission join the
            # revenue_month stat and invoices already use (COALESCE(rate,
            # guard's base_rate)) — never a second, drifting calculation.
            weeks_n = qs.get('weeks',['8'])[0]
            try: weeks_n = max(4, min(int(weeks_n), 26))
            except ValueError: weeks_n = 8
            cutoff_dt = datetime.now() - timedelta(weeks=weeks_n)
            cutoff = cutoff_dt.strftime('%Y-%m-%d')
            db = get_db()
            sub_rows = RL(db.execute('''
                SELECT sub.shift_date, sub.total_hours,
                       (sub.total_hours * COALESCE(r.rate, g.base_rate)) as amount
                FROM submissions sub
                JOIN guards g ON g.id=sub.guard_id
                LEFT JOIN rates r ON r.guard_id=sub.guard_id AND r.site_id=sub.site_id
                WHERE sub.status='approved' AND sub.shift_date >= ?
            ''', (cutoff,)).fetchall())
            inc_rows = RL(db.execute(
                "SELECT occurred_at, status FROM incidents WHERE occurred_at >= ?", (cutoff,)
            ).fetchall())
            db.close()

            def week_start(date_str):
                d = datetime.strptime(str(date_str)[:10], '%Y-%m-%d')
                return (d - timedelta(days=d.weekday())).strftime('%Y-%m-%d')

            weeks = []
            cursor = cutoff_dt - timedelta(days=cutoff_dt.weekday())
            end = datetime.now()
            while cursor <= end:
                weeks.append(cursor.strftime('%Y-%m-%d'))
                cursor += timedelta(days=7)

            revenue = {w: 0.0 for w in weeks}
            hours   = {w: 0.0 for w in weeks}
            for r in sub_rows:
                wk = week_start(r['shift_date'])
                if wk in revenue:
                    revenue[wk] += r['amount'] or 0
                    hours[wk]   += r['total_hours'] or 0

            incidents = {w: {'open':0,'reviewing':0,'resolved':0} for w in weeks}
            for r in inc_rows:
                wk = week_start(r['occurred_at'])
                if wk in incidents:
                    st = r['status'] if r['status'] in ('open','reviewing','resolved') else 'open'
                    incidents[wk][st] += 1

            self.send_json({
                'weeks': weeks,
                'revenue': [round(revenue[w], 2) for w in weeks],
                'hours': [round(hours[w], 1) for w in weeks],
                'incidents': {
                    'open':      [incidents[w]['open']      for w in weeks],
                    'reviewing': [incidents[w]['reviewing'] for w in weeks],
                    'resolved':  [incidents[w]['resolved']  for w in weeks],
                }
            }); return

        if path == '/api/licenses/expiring':
            # within_days omitted = everyone with an expiry date on file, for
            # the Reports export; the dashboard panel always passes 30.
            within = qs.get('within_days',[None])[0]
            db = get_db()
            rows = expiring_items(db, within_days=int(within) if within else None)
            db.close(); self.send_json(rows); return

        m = re.match(r'^/api/guards/([^/]+)/availability-status$', path)
        if m:
            date = qs.get('date',[None])[0]
            if not date: self.err('date required'); return
            db = get_db()
            status = guard_availability_status(db, m.group(1), date)
            db.close(); self.send_json(status); return

        if path == '/api/submissions':
            db = get_db(); where=[]; params=[]
            s = sessions.get(self.headers.get('X-Auth-Token',''), {})
            if qs.get('status'):      where.append('sub.status=?');          params.append(qs['status'][0])
            if qs.get('guard_id'):    where.append('sub.guard_id=?');        params.append(qs['guard_id'][0])
            if qs.get('site_id'):     where.append('sub.site_id=?');         params.append(qs['site_id'][0])
            if qs.get('site_name'):   where.append('s.name LIKE ?');         params.append(f"%{qs['site_name'][0]}%")
            if qs.get('client_name'): where.append('s.client_name LIKE ?'); params.append(f"%{qs['client_name'][0]}%")
            if qs.get('date_from'):   where.append('sub.shift_date>=?');     params.append(qs['date_from'][0])
            if qs.get('date_to'):     where.append('sub.shift_date<=?');     params.append(qs['date_to'][0])
            wc = ('WHERE '+' AND '.join(where)) if where else ''
            rows = RL(db.execute(f'''
                SELECT sub.*, g.name as guard_name, g.license_number,
                       s.name as site_name, s.client_name
                FROM submissions sub
                JOIN guards g ON g.id=sub.guard_id
                JOIN sites  s ON s.id=sub.site_id
                {wc}
                ORDER BY sub.shift_date DESC, sub.submitted_at DESC
            ''', params).fetchall())
            db.close(); self.send_json(rows); return

        if path == '/api/rates':
            db = get_db()
            self.send_json(RL(db.execute('''
                SELECT r.*, g.name as guard_name, s.name as site_name, s.client_name
                FROM rates r
                JOIN guards g ON g.id=r.guard_id
                JOIN sites  s ON s.id=r.site_id
                ORDER BY g.name, s.name
            ''').fetchall()))
            db.close(); return

        if path == '/api/invoice':
            rows, total = invoice_query(qs)
            self.send_json({'rows': rows, 'total': total}); return

        if path == '/api/invoice/pdf':
            rows, total = invoice_query(qs)
            cn = qs.get('client_name',[''])[0]; df = qs.get('date_from',[''])[0]; dt = qs.get('date_to',[''])[0]
            try: data = make_pdf(rows, cn or 'All Clients', df or '—', dt or '—', total)
            except Exception as e:
                self.err(f'PDF failed: {e}. Run: py -m pip install reportlab', 500); return
            fn = f"BOS_invoice_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
            db = get_db(); audit(db, s, 'INVOICE_PDF', f'client={cn} {df}~{dt}'); db.commit(); db.close()
            self.send_download(data, 'application/pdf', fn); return

        if path == '/api/invoice/xlsx':
            if not OPENPYXL_OK: self.err('Run: py -m pip install openpyxl', 500); return
            rows, total = invoice_query(qs)
            cn = qs.get('client_name',[''])[0]; df = qs.get('date_from',[''])[0]; dt = qs.get('date_to',[''])[0]
            data = make_xlsx(rows, cn or 'All Clients', df, dt, total)
            fn   = f"BOS_invoice_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
            db = get_db(); audit(db, s, 'INVOICE_XLSX', f'client={cn} {df}~{dt}'); db.commit(); db.close()
            self.send_download(data,
                'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', fn); return

        if path == '/api/invoice/csv':
            rows, total = invoice_query(qs)
            buf = io.StringIO(); w = csv.writer(buf)
            w.writerow(['Date','Guard','Site','Client','Start','End','Hours','Rate','Amount'])
            for r in rows:
                w.writerow([r['shift_date'],r['guard_name'],r['site_name'],r['client_name'],
                             r['start_time'],r['end_time'],r['total_hours'],r['rate'],r['amount']])
            w.writerow([]); w.writerow(['','','','','','','','TOTAL',round(total,2)])
            data = ('\ufeff'+buf.getvalue()).encode('utf-8')
            fn   = f"BOS_invoice_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            self.send_download(data,'text/csv; charset=utf-8', fn); return

        if path == '/api/availability/export':
            # The weekly availability board as a spreadsheet: one row per guard,
            # one column per day, matching what's on screen (including the
            # Working/Free/On Leave filter the user has applied).
            if not OPENPYXL_OK: self.err('Run: py -m pip install openpyxl', 500); return
            date_from = qs.get('date_from',[None])[0]
            if not date_from: self.err('date_from required'); return
            only = qs.get('filter',['all'])[0]
            start = datetime.strptime(date_from, '%Y-%m-%d')
            week = [(start + timedelta(days=i)).strftime('%Y-%m-%d') for i in range(7)]
            # days=ISO,ISO limits the export to the days selected on the board.
            picked = [d for d in qs.get('days',[''])[0].split(',') if d in week]
            days = picked or week
            db = get_db()
            guards = RL(db.execute('SELECT id,name FROM guards WHERE active=1 ORDER BY name').fetchall())
            # Query the full week — `days` may be a subset, so days[6] isn't safe.
            shifts = RL(db.execute('''SELECT sh.*, s.name as site_name FROM shifts sh
                                      JOIN sites s ON s.id=sh.site_id
                                      WHERE sh.shift_date>=? AND sh.shift_date<=?
                                        AND COALESCE(sh.cancelled,0)=0''',
                                   (week[0], week[6])).fetchall())
            leave = RL(db.execute('''SELECT * FROM guard_leave
                                     WHERE start_date<=? AND end_date>=?''',
                                  (week[6], week[0])).fetchall())
            db.close()

            def day_shifts(gid, d):
                return [x for x in shifts if x['guard_id']==gid and x['shift_date']==d]
            def day_leave(gid, d):
                for l in leave:
                    if l['guard_id']==gid and l['start_date'] <= d <= l['end_date']: return l
                return None
            def day_full_leave(gid, d):
                # Matches the board: only a full-day record counts as on leave —
                # "free from 18:00" still leaves the guard rosterable.
                l = day_leave(gid, d)
                return l if (l and not l.get('available_from')) else None
            def cell(gid, d):
                sh = day_shifts(gid, d)
                if sh:
                    return '\n'.join(f"{x['start_time']}-{x['end_time'] or 'Required'} {x['site_name']}" for x in sh)
                lv = day_leave(gid, d)
                if lv: return f"Free from {lv['available_from']}" if lv.get('available_from') else 'On Leave'
                return 'Free'

            # Same rule as the board: working/on-leave means ANY day in scope,
            # free means EVERY day in scope.
            def keep(g):
                if only == 'working': return any(day_shifts(g['id'], d) for d in days)
                if only == 'leave':   return any(day_full_leave(g['id'], d) for d in days)
                if only == 'free':
                    return all(not day_shifts(g['id'], d) and not day_full_leave(g['id'], d) for d in days)
                return True

            rows = [[g['name']] + [cell(g['id'], d) for d in days] for g in guards if keep(g)]
            # Weekday comes from the date, not the loop index — `days` can be a
            # subset, so index 0 isn't necessarily Monday.
            headers = ['Guard'] + [f"{DAY_NAMES[datetime.strptime(d,'%Y-%m-%d').weekday()]} {d[8:10]}/{d[5:7]}"
                                   for d in days]
            out = rows_to_xlsx(headers, rows, 'Availability')
            audit_db = get_db(); audit(audit_db, s, 'AVAILABILITY_EXPORT',
                                      f'{days[0]}~{days[-1]} ({len(days)}d, {only})')
            audit_db.commit(); audit_db.close()
            self.send_download(out, 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                               f'BOS_Availability_{days[0]}.xlsx'); return

        if path == '/api/reports/catalog':
            self.send_json([{'id':k,'category':v['category'],'title':v['title'],'desc':v['desc']}
                             for k,v in REPORTS.items()]); return

        if path == '/api/reports/run':
            rid = qs.get('report',[''])[0]
            entry = REPORTS.get(rid)
            if not entry: self.err('Unknown report'); return
            try:
                headers, data = entry['fn'](qs)
            except Exception as e:
                self.err(f'Report failed: {e}', 500); return
            fmt   = qs.get('format',['csv'])[0]
            stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            safe  = re.sub(r'[^A-Za-z0-9]+','_', entry['title']).strip('_')
            if fmt == 'xlsx':
                if not OPENPYXL_OK: self.err('Run: py -m pip install openpyxl', 500); return
                out = rows_to_xlsx(headers, data, entry['title'])
                db = get_db(); audit(db, s, 'REPORT_RUN', f"{entry['title']} xlsx"); db.commit(); db.close()
                self.send_download(out, 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                                    f'BOS_{safe}_{stamp}.xlsx'); return
            out = rows_to_csv(headers, data)
            db = get_db(); audit(db, s, 'REPORT_RUN', f"{entry['title']} csv"); db.commit(); db.close()
            self.send_download(out, 'text/csv; charset=utf-8', f'BOS_{safe}_{stamp}.csv'); return

        if path == '/api/reminders/all':
            db = get_db()
            self.send_json(RL(db.execute('''
                SELECT r.*, g.name as guard_name FROM reminders r
                LEFT JOIN guards g ON g.id=r.guard_id
                ORDER BY r.created_at DESC LIMIT 200
            ''').fetchall()))
            db.close(); return

        # Inbox: one row per guard who has an active conversation, newest first,
        # with the last message and how many of the guard's are still unread.
        if path == '/api/messages/threads':
            db = get_db()
            rows = RL(db.execute('''
                SELECT g.id as guard_id, g.name as guard_name,
                       (SELECT body FROM messages WHERE guard_id=g.id ORDER BY created_at DESC LIMIT 1) as last_body,
                       (SELECT sender FROM messages WHERE guard_id=g.id ORDER BY created_at DESC LIMIT 1) as last_sender,
                       (SELECT created_at FROM messages WHERE guard_id=g.id ORDER BY created_at DESC LIMIT 1) as last_at,
                       (SELECT COUNT(*) FROM messages WHERE guard_id=g.id AND sender='guard' AND read_at IS NULL) as unread,
                       COALESCE(qs.status, 'open') as query_status, qs.ticket_number, qs.category
                FROM guards g
                LEFT JOIN guard_query_status qs ON qs.guard_id=g.id
                WHERE EXISTS (SELECT 1 FROM messages m WHERE m.guard_id=g.id)
                ORDER BY last_at DESC
            ''').fetchall())
            db.close(); self.send_json(rows); return

        if path == '/api/messages':
            gid = qs.get('guard_id',[None])[0]
            if not gid: self.err('guard_id required'); return
            db = get_db()
            rows = RL(db.execute(
                'SELECT * FROM messages WHERE guard_id=? ORDER BY created_at ASC', (gid,)).fetchall())
            db.close(); self.send_json(rows); return

        if path == '/api/faqs':
            db = get_db()
            rows = RL(db.execute('SELECT * FROM faqs ORDER BY sort_order').fetchall())
            db.close(); self.send_json(rows); return

        if path == '/api/bot/knowledge-base':
            db = get_db()
            rows = {r['key']: r['value'] for r in db.execute('SELECT key,value FROM bot_knowledge_base').fetchall()}
            db.close()
            self.send_json({'fields': [{'section':sec,'key':k,'label':lbl,'value':rows.get(k,'')}
                                        for sec,k,lbl in BOT_KB_FIELDS]}); return

        # ── Policies (admins upload/manage; guards must sign mandatory ones
        #    before their first clock-in) ────────────────────────────────────
        if path == '/api/applications':
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            rows = RL(db.execute('SELECT * FROM job_applications ORDER BY created_at DESC').fetchall())
            for a in rows:
                a['resume_url'] = f"/uploads/{a['resume_filename']}" if a['resume_filename'] else None
            db.close(); self.send_json(rows); return

        if path == '/api/policies':
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            total_guards = db.execute('SELECT COUNT(*) FROM guards WHERE active=1').fetchone()[0]
            rows = RL(db.execute('SELECT * FROM policies ORDER BY active DESC, created_at DESC').fetchall())
            for p in rows:
                p['signed_count'] = db.execute(
                    'SELECT COUNT(*) FROM policy_signatures WHERE policy_id=?', (p['id'],)).fetchone()[0]
                p['total_guards'] = total_guards
                p['file_url'] = f"/uploads/{p['file_filename']}" if p['file_filename'] else None
            db.close(); self.send_json(rows); return

        m = re.match(r'^/api/policies/([^/]+)/signatures$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            policy = R(db.execute('SELECT id FROM policies WHERE id=?', (m.group(1),)).fetchone())
            if not policy: db.close(); self.err('Policy not found', 404); return
            guards = RL(db.execute('SELECT id,name FROM guards WHERE active=1 ORDER BY name').fetchall())
            signed = {r['guard_id']: r['signed_at'] for r in db.execute(
                'SELECT guard_id,signed_at FROM policy_signatures WHERE policy_id=?', (m.group(1),)).fetchall()}
            db.close()
            self.send_json([{'guard_id': g['id'], 'name': g['name'], 'signed_at': signed.get(g['id'])}
                             for g in guards]); return

        # ── Guard Star Ratings (admin-only; guards never see these) ──────────
        if path == '/api/ratings/guards':
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            guard_ids = [r['id'] for r in db.execute('SELECT id FROM guards WHERE active=1 ORDER BY name').fetchall()]
            out = [compute_guard_rating(db, gid) for gid in guard_ids]
            db.close()
            self.send_json([r for r in out if r]); return

        m = re.match(r'^/api/ratings/guards/([^/]+)/notes$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            rows = RL(db.execute(
                'SELECT * FROM guard_rating_notes WHERE guard_id=? ORDER BY entry_date DESC, created_at DESC',
                (m.group(1),)).fetchall())
            db.close(); self.send_json(rows); return

        m = re.match(r'^/api/ratings/guards/([^/]+)$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            rating = compute_guard_rating(db, m.group(1))
            db.close()
            if not rating: self.err('Guard not found', 404); return
            self.send_json(rating); return

        if path == '/api/admins':
            s2 = self.require_admin('administrator')
            if not s2: return
            db = get_db()
            rows = RL(db.execute(
                'SELECT id,name,email,role,active,last_login,created_at FROM admins ORDER BY created_at').fetchall())
            # Administrator cannot see superadmin accounts
            if s2.get('role') == 'administrator':
                rows = [r for r in rows if r.get('role') != 'superadmin']
            for r in rows:
                if r['role'] == 'client':
                    r['site_ids'] = self.client_site_ids(r['id'])
            db.close()
            self.send_json(rows); return

        if path == '/api/audit':
            # Guard actions (logins, clock-in/out, incidents, checkpoint scans,
            # availability changes) share this table so there's one durable
            # record of "who did what, when" for compliance/dispute purposes —
            # but there are 100+ guards clocking in and out daily, so by
            # default they're filtered out here to keep the admin-actions view
            # usable; include_guard=1 brings them back in for when they're
            # actually needed.
            include_guard = qs.get('include_guard',['0'])[0] == '1'
            where = '' if include_guard else "WHERE action NOT LIKE 'GUARD_%'"
            db = get_db()
            self.send_json(RL(db.execute(
                f'SELECT * FROM audit_log {where} ORDER BY created_at DESC LIMIT 300').fetchall()))
            db.close(); return

        if path == '/api/backup/download':
            # Superadmin only — streams a fresh snapshot of the live DB so it can
            # be saved off-Railway. The on-volume rotating snapshots (BACKUPS_PATH)
            # protect against a bad migration or accidental delete, but not
            # against losing the volume itself; this is the only thing that does.
            s = self.require_admin('superadmin')
            if s is None: return
            try:
                path_ = run_db_backup()
            except Exception as e:
                self.err(f'Backup failed: {e}', 500); return
            with open(path_, 'rb') as f: data = f.read()
            db = get_db()
            audit(db, s, 'BACKUP_DOWNLOAD'); db.commit(); db.close()
            stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            self.send_download(data, 'application/octet-stream', f'bos_backup_{stamp}.db'); return

        # Data retention (Privacy Act 1988 APP 11.2) — inactive guards whose
        # last real activity (their most recent shift, or account creation if
        # they never had one) is past RETENTION_YEARS and haven't already been
        # de-identified. Superadmin only: this is a review queue for a
        # deliberate, one-way action, not something a manager stumbles into.
        if path == '/api/retention/candidates':
            s2 = self.require_admin('superadmin')
            if not s2: return
            db = get_db()
            rows = RL(db.execute('''
                SELECT g.id, g.name, g.employee_no, g.created_at,
                       (SELECT MAX(shift_date) FROM shifts WHERE guard_id=g.id) as last_shift_date
                FROM guards g WHERE g.active=0 AND g.anonymized_at IS NULL
            ''').fetchall())
            db.close()
            cutoff = (datetime.now() - timedelta(days=365*RETENTION_YEARS)).strftime('%Y-%m-%d')
            candidates = []
            for r in rows:
                last_activity = r['last_shift_date'] or (r['created_at'] or '')[:10]
                if last_activity and last_activity < cutoff:
                    candidates.append({'id': r['id'], 'name': r['name'], 'employee_no': r['employee_no'],
                                        'last_activity': last_activity})
            self.send_json({'retention_years': RETENTION_YEARS, 'candidates': candidates}); return

        # Feature flags — superadmin manages them (Organization > Feature
        # Flags); this list view is the management screen's data source.
        if path == '/api/feature-flags':
            s2 = self.require_admin('superadmin')
            if not s2: return
            db = get_db()
            rows = RL(db.execute('SELECT * FROM feature_flags ORDER BY key').fetchall())
            db.close()
            self.send_json(rows); return

        if path == '/api/incidents':
            db = get_db(); where=[]; params=[]
            if qs.get('status'):  where.append('i.status=?');  params.append(qs['status'][0])
            if qs.get('site_id'): where.append('i.site_id=?'); params.append(qs['site_id'][0])
            wc = ('WHERE '+' AND '.join(where)) if where else ''
            rows = RL(db.execute(f'''
                SELECT i.*, g.name as guard_name, s.name as site_name, s.client_name
                FROM incidents i
                JOIN guards g ON g.id=i.guard_id
                JOIN sites  s ON s.id=i.site_id
                {wc} ORDER BY i.occurred_at DESC LIMIT 300''', params).fetchall())
            db.close(); self.send_json(rows); return

        if path == '/api/panic-alerts':
            db = get_db(); where=[]; params=[]
            if qs.get('status'): where.append('p.status=?'); params.append(qs['status'][0])
            wc = ('WHERE '+' AND '.join(where)) if where else ''
            rows = RL(db.execute(f'''
                SELECT p.*, g.name as guard_name, g.phone as guard_phone
                FROM panic_alerts p JOIN guards g ON g.id=p.guard_id
                {wc} ORDER BY p.created_at DESC LIMIT 100''', params).fetchall())
            db.close(); self.send_json(rows); return

        if path == '/api/activity':
            db = get_db()
            scans = RL(db.execute('''
                SELECT 'checkpoint' as kind, cs.scanned_at as at, cs.checkpoint_name as label,
                       cs.distance_m, g.name as guard_name, s.name as site_name, s.id as site_id
                FROM checkpoint_scans cs
                JOIN guards g ON g.id=cs.guard_id
                JOIN sites  s ON s.id=cs.site_id
                ORDER BY cs.scanned_at DESC LIMIT 60''').fetchall())
            incidents = RL(db.execute('''
                SELECT 'incident' as kind, i.occurred_at as at, i.type as label,
                       i.status, g.name as guard_name, s.name as site_name, s.id as site_id
                FROM incidents i
                JOIN guards g ON g.id=i.guard_id
                JOIN sites  s ON s.id=i.site_id
                ORDER BY i.occurred_at DESC LIMIT 60''').fetchall())
            signins = RL(db.execute('''
                SELECT 'signin' as kind, sub.submitted_at as at, sub.location_verified,
                       sub.distance_m, g.name as guard_name, s.name as site_name, s.id as site_id
                FROM submissions sub
                JOIN guards g ON g.id=sub.guard_id
                JOIN sites  s ON s.id=sub.site_id
                ORDER BY sub.submitted_at DESC LIMIT 60''').fetchall())
            db.close()
            feed = sorted(scans+incidents+signins, key=lambda r:r['at'], reverse=True)[:80]
            self.send_json(feed); return

        if path == '/api/shifts':
            db = get_db(); where=[]; params=[]
            if qs.get('date_from'): where.append('sh.shift_date>=?'); params.append(qs['date_from'][0])
            if qs.get('date_to'):   where.append('sh.shift_date<=?'); params.append(qs['date_to'][0])
            if qs.get('guard_id'):  where.append('sh.guard_id=?');    params.append(qs['guard_id'][0])
            if qs.get('site_id'):   where.append('sh.site_id=?');     params.append(qs['site_id'][0])
            wc = ('WHERE '+' AND '.join(where)) if where else ''
            rows = RL(db.execute(f'''
                SELECT sh.*, g.name as guard_name, s.name as site_name, s.client_name
                FROM shifts sh
                JOIN guards g ON g.id=sh.guard_id
                JOIN sites  s ON s.id=sh.site_id
                {wc} ORDER BY sh.shift_date DESC, sh.start_time DESC LIMIT 500
            ''', params).fetchall())
            db.close()
            rows = with_shift_status(rows)
            status_f = qs.get('status',[None])[0]
            if status_f: rows = [r for r in rows if r['status']==status_f]
            self.send_json(rows); return

        if path == '/api/shifts/live':
            today = datetime.now().strftime('%Y-%m-%d')
            date_from = qs.get('date_from',[today])[0]
            date_to   = qs.get('date_to',[today])[0]
            db = get_db()
            rows = RL(db.execute('''
                SELECT sh.*, g.name as guard_name, s.name as site_name, s.client_name
                FROM shifts sh
                JOIN guards g ON g.id=sh.guard_id
                JOIN sites  s ON s.id=sh.site_id
                WHERE sh.shift_date>=? AND sh.shift_date<=? AND sh.cancelled=0
                ORDER BY sh.shift_date ASC, sh.start_time ASC
            ''', (date_from, date_to)).fetchall())
            db.close()
            rows = with_shift_status(rows)
            counts = {'scheduled':0,'missed':0,'in_progress':0,'completed':0}
            for r in rows: counts[r['status']] = counts.get(r['status'],0) + 1
            self.send_json({'shifts':rows, 'counts':counts, 'total':len(rows)}); return

        self.send_response(404); self.end_headers()

    def do_POST(self): self._dispatch('POST', self._route_POST)

    # ── POST ───────────────────────────────────────────────────────────────────
    def _route_POST(self):
        path = urlparse(self.path).path
        data = self.read_json()

        # Public job-application submission — no auth, reachable by anyone
        # with the /apply link. Rate-limited by IP since it's the one write
        # endpoint in this app open to the public internet.
        if path == '/api/apply':
            ip = self.client_ip()
            if apply_rate_limited(ip):
                self.err('Too many submissions from this device. Please try again later.', 429); return
            name = (data.get('name') or '').strip()
            email = (data.get('email') or '').strip()
            phone = (data.get('phone') or '').strip()
            if not name or not email or not phone:
                self.err('Name, email and phone are required'); return
            if len(name) > 200 or len(email) > 200 or len(phone) > 60:
                self.err('One of the fields is too long'); return
            try:
                resume_filename = save_uploaded_document(data) or ''
            except ValueError as e:
                self.err(str(e)); return
            db = get_db()
            aid = str(uuid.uuid4())
            db.execute('''INSERT INTO job_applications
                (id,name,email,phone,position,has_license,license_number,license_expiry,
                 experience,availability,message,resume_filename)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)''',
                (aid, name, email, phone, (data.get('position') or '').strip()[:100],
                 1 if data.get('has_license') else 0, (data.get('license_number') or '').strip()[:100],
                 (data.get('license_expiry') or None), (data.get('experience') or '').strip()[:200],
                 (data.get('availability') or '').strip()[:500], (data.get('message') or '').strip()[:3000],
                 resume_filename))
            db.commit(); db.close()
            record_apply_submission(ip)
            self.send_json({'ok': True}, 201); return

        if path == '/api/login':
            ip = self.client_ip()
            if login_rate_limited(ip):
                self.err('Too many failed login attempts. Please try again in a few minutes.', 429); return
            db  = get_db()
            email_in = data.get('email','').strip().lower()
            row = R(db.execute('SELECT * FROM admins WHERE email=? AND active=1',
                               (email_in,)).fetchone())
            db.close()
            if row:
                pw_ok = verify_password(data.get('password',''), row['password_hash'], row['salt'])
                if not pw_ok:
                    record_login_failure(ip)
                    self.err('Invalid email or password', 401); return
            else:
                record_login_failure(ip)
                self.err('Invalid email or password', 401); return
            record_login_success(ip)
            token = str(uuid.uuid4())
            must_change = bool(row.get('must_change_password', 0))
            mfa_on = bool(row.get('mfa_enabled', 0))
            now = time.time()
            sessions[token] = {'admin_id':row['id'],'name':row['name'],
                                'email':row['email'],'role':row['role'],
                                'must_change_password': must_change, 'mfa_pending': False,
                                'created_at': now, 'last_seen': now}
            persist_session(sessions, token, sessions[token])
            # First-time login: force password change before granting full access
            if must_change:
                self.send_json({'force_password_change': True, 'token': token,
                                'name': row['name']}); return
            # Second factor required before this session can touch anything —
            # /api/mfa/login-verify is the only route a pending session can reach.
            if mfa_on:
                sessions[token]['mfa_pending'] = True
                persist_session(sessions, token, sessions[token])
                self.send_json({'mfa_required': True, 'token': token}); return
            db = get_db()
            db.execute('UPDATE admins SET last_login=? WHERE id=?',
                       (datetime.now().isoformat(), row['id']))
            audit(db, sessions[token], 'LOGIN')
            db.commit(); db.close()
            self.send_json({'token':token,'id':row['id'],'name':row['name'],'role':row['role'],'company':COMPANY_NAME}); return

        if path == '/api/logout':
            token = self.headers.get('X-Auth-Token','')
            s = sessions.pop(token, None)
            if s:
                drop_persisted_session(token)
                db = get_db(); audit(db, s, 'LOGOUT'); db.commit(); db.close()
            self.send_json({'ok':True}); return

        if path == '/api/guard/login':
            ip = self.client_ip()
            if login_rate_limited(ip):
                self.err('Too many failed login attempts. Please try again in a few minutes.', 429); return
            db = get_db()
            email_in = data.get('email','').strip().lower()
            row = R(db.execute('SELECT * FROM guards WHERE lower(email)=? AND active=1',
                               (email_in,)).fetchone())
            db.close()
            if not row or not row.get('password_hash') or \
               not verify_password(data.get('password',''), row['password_hash'], row['salt']):
                record_login_failure(ip)
                self.err('Invalid email or password', 401); return
            record_login_success(ip)
            token = str(uuid.uuid4())
            must_change = bool(row.get('must_change_password', 0))
            now = time.time()
            guard_sessions[token] = {'guard_id':row['id'],'name':row['name'],'email':row['email'],
                                      'must_change_password': must_change,
                                      'created_at': now, 'last_seen': now}
            persist_session(guard_sessions, token, guard_sessions[token])
            if must_change:
                self.send_json({'force_password_change': True, 'token': token,
                                'name': row['name']}); return
            db = get_db()
            db.execute('UPDATE guards SET last_login=? WHERE id=?',
                       (datetime.now().isoformat(), row['id']))
            audit(db, {'admin_id':row['id'],'name':row['name']}, 'GUARD_LOGIN')
            db.commit(); db.close()
            self.send_json({'token':token,'id':row['id'],'name':row['name'],'company':COMPANY_NAME}); return

        if path == '/api/guard/logout':
            token = self.headers.get('X-Auth-Token','')
            if guard_sessions.pop(token, None) is not None:
                drop_persisted_session(token)
            self.send_json({'ok':True}); return

        # First-time / forced password setup — mirrors /api/setup-password but
        # on the guards table and guard_sessions, a separate privilege domain
        if path == '/api/guard/setup-password':
            gs0 = self.get_guard_session()
            if not gs0: self.err('Unauthorized', 401); return
            if not gs0.get('must_change_password'):
                self.err('No password change required for this session', 400); return
            new_pw  = data.get('new_password', '')
            conf_pw = data.get('confirm_password', '')
            if len(new_pw) < 6:
                self.err('Password must be at least 6 characters', 400); return
            if new_pw != conf_pw:
                self.err('Passwords do not match', 400); return
            h, salt = hash_password(new_pw)
            db = get_db()
            db.execute('''UPDATE guards SET password_hash=?, salt=?, must_change_password=0, last_login=?
                          WHERE id=?''', (h, salt, datetime.now().isoformat(), gs0['guard_id']))
            db.commit(); db.close()
            gs0['must_change_password'] = False
            persist_session(guard_sessions, self.headers.get('X-Auth-Token',''), gs0)
            self.send_json({'token': self.headers.get('X-Auth-Token',''),
                            'id': gs0['guard_id'], 'name': gs0['name'], 'company': COMPANY_NAME}); return

        # Emergency alert — deliberately available even mid-forced-password-
        # change, same as login/logout/setup-password above: a safety feature
        # should have as few preconditions as possible before it works.
        if path == '/api/guard/panic':
            gs0 = self.get_guard_session()
            if not gs0: self.err('Unauthorized', 401); return
            lat, lng = data.get('lat'), data.get('lng')
            db = get_db()
            aid = str(uuid.uuid4())
            db.execute('INSERT INTO panic_alerts (id,guard_id,lat,lng) VALUES (?,?,?,?)',
                       (aid, gs0['guard_id'], lat, lng))
            audit(db, {'admin_id':gs0['guard_id'],'name':gs0['name']}, 'GUARD_PANIC_ALERT',
                  f"lat={lat},lng={lng}" if lat is not None else 'location unavailable')
            db.commit(); db.close()
            maps_link = f"https://www.google.com/maps?q={lat},{lng}" if lat is not None and lng is not None \
                        else 'location unavailable'
            send_email(DEFAULT_ADMIN_EMAIL, f'EMERGENCY ALERT - {gs0["name"]}',
                       f"{gs0['name']} has triggered an emergency alert in the Guard Portal.\n\n"
                       f"Location: {maps_link}\n\nPlease respond immediately.")
            self.send_json({'ok':True, 'id':aid}, 201); return

        # ── Client portal: self-service shift creation ────────────────────────
        # New shifts a client books land un-published, exactly like a shift an
        # admin creates by hand — nothing reaches the guard (no email/push)
        # until someone on staff runs the existing Publish step. That keeps a
        # real human in the loop before a guard is ever notified, without
        # requiring a second, parallel approval system: it's the same queue
        # admin already reviews every time they build a roster.
        if path == '/api/client/shifts':
            s3 = self.require_client()
            if s3 is None: return
            for f in ['site_id','guard_id','shift_date','start_time']:
                if not data.get(f): self.err(f'{f} required'); return
            if data['site_id'] not in self.client_site_ids(s3['admin_id']):
                self.err('Not your site', 403); return
            if data['shift_date'] < datetime.now().strftime('%Y-%m-%d'):
                self.err('Cannot schedule a shift in the past'); return
            db = get_db()
            eligible = {g['id'] for g in client_eligible_guards(db, data['site_id'])}
            if data['guard_id'] not in eligible:
                db.close(); self.err('That guard is not available to be booked at this site'); return
            conflict = availability_conflict(db, data['guard_id'], data['shift_date'], data['start_time'])
            if conflict:
                db.close(); self.err(f'Cannot book this guard: {conflict}'); return
            shid = str(uuid.uuid4())
            db.execute('''INSERT INTO shifts (id,guard_id,site_id,shift_date,start_time,end_time,
                          position,notes,created_by,published) VALUES (?,?,?,?,?,?,?,?,?,0)''',
                       (shid, data['guard_id'], data['site_id'], data['shift_date'], data['start_time'],
                        data.get('end_time',''), data.get('position',''), data.get('notes',''),
                        f"client:{s3['name']}"))
            audit(db, {'admin_id':s3['admin_id'],'name':s3['name']}, 'CLIENT_SHIFT_CREATE',
                  f"{data['shift_date']} {data['start_time']}-{data.get('end_time') or 'Required'} site={data['site_id']}")
            db.commit()
            row = with_shift_status([R(db.execute('''SELECT sh.*, g.name as guard_name FROM shifts sh
                JOIN guards g ON g.id=sh.guard_id WHERE sh.id=?''', (shid,)).fetchone())])[0]
            db.close(); self.send_json(row, 201); return

        # ── Guard-authenticated below — but only for /api/guard/* paths, so a
        # request for anything else (admin routes included) is left alone to
        # fall through to /api/setup-password and Admin-only below, instead
        # of being incorrectly gated by require_guard() ──
        guard_path = path.startswith('/api/guard/')
        if guard_path:
            gsx = self.require_guard()
            if gsx is None: return
            if gsx.get('must_change_password'):
                self.err('Please set your password before continuing', 403); return

        if path == '/api/guard/change-password':
            current = data.get('current_password','')
            new_pw  = data.get('new_password','')
            if not current or not new_pw: self.err('current and new password required'); return
            db = get_db()
            row = R(db.execute('SELECT * FROM guards WHERE id=?',(gsx['guard_id'],)).fetchone())
            if not verify_password(current, row['password_hash'], row['salt']):
                db.close(); self.err('Current password incorrect', 401); return
            h, salt = hash_password(new_pw)
            db.execute('UPDATE guards SET password_hash=?,salt=? WHERE id=?', (h, salt, gsx['guard_id']))
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        if path == '/api/guard/push/subscribe':
            sub = data.get('subscription') or {}
            endpoint = sub.get('endpoint'); keys = sub.get('keys') or {}
            if not endpoint or not keys.get('p256dh') or not keys.get('auth'):
                self.err('Invalid push subscription'); return
            db = get_db()
            # Upsert on endpoint: the same browser subscription re-registering
            # (e.g. after a token refresh) should replace, not duplicate.
            db.execute('DELETE FROM push_subscriptions WHERE endpoint=?', (endpoint,))
            db.execute('''INSERT INTO push_subscriptions (id,guard_id,endpoint,p256dh,auth)
                          VALUES (?,?,?,?,?)''',
                       (str(uuid.uuid4()), gsx['guard_id'], endpoint, keys['p256dh'], keys['auth']))
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        if path == '/api/guard/push/unsubscribe':
            endpoint = data.get('endpoint')
            if not endpoint: self.err('endpoint required'); return
            db = get_db()
            db.execute('DELETE FROM push_subscriptions WHERE endpoint=? AND guard_id=?',
                       (endpoint, gsx['guard_id']))
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        if path == '/api/guard/submissions':
            for f in ['site_id','shift_date','start_time','end_time','total_hours']:
                if not data.get(f): self.err(f'{f} required'); return
            db = get_db()
            site = R(db.execute('SELECT lat,lng,geofence_radius,name FROM sites WHERE id=?',
                                (data['site_id'],)).fetchone())
            lat = lng = dist = None
            location_verified = 0
            if site and site.get('lat') is not None and site.get('lng') is not None:
                if data.get('lat') is None or data.get('lng') is None:
                    db.close()
                    self.err('Location access is required to sign in at this site. Please enable location and try again.', 403); return
                lat, lng = float(data['lat']), float(data['lng'])
                radius = site.get('geofence_radius') or 200
                dist = haversine_m(site['lat'], site['lng'], lat, lng)
                if dist > radius:
                    db.close()
                    self.err(f"You must be within {radius}m of {site['name']} to sign in. "
                             f"You are currently {int(dist)}m away — move closer and try again.", 403); return
                location_verified = 1
            try:
                photo = save_uploaded_photo(data)
            except ValueError as e:
                db.close(); self.err(str(e)); return
            sid = str(uuid.uuid4())
            db.execute('''INSERT INTO submissions
                (id,guard_id,site_id,shift_date,start_time,end_time,total_hours,notes,photo_filename,
                 lat,lng,distance_m,location_verified)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (sid,gsx['guard_id'],data['site_id'],data['shift_date'],
                 data['start_time'],data['end_time'],float(data['total_hours']),
                 data.get('notes',''), photo, lat, lng, dist, location_verified))
            audit(db, {'admin_id':gsx['guard_id'],'name':gsx['name']}, 'GUARD_SUBMISSION',
                  f"{data['shift_date']} {data['start_time']}-{data['end_time']} @ {site['name'] if site else data['site_id']}")
            db.commit(); db.close()
            self.send_json({'id':sid,'message':'Shift submitted successfully!'}, 201); return

        # Guard checks in at a patrol checkpoint, GPS-gated
        if path == '/api/guard/checkpoints/scan':
            for f in ['checkpoint_id','lat','lng']:
                if data.get(f) is None: self.err(f'{f} required'); return
            db = get_db()
            # Offline queue replay: the client attaches the same client_scan_id
            # every time it retries this exact scan attempt. If it already
            # landed (the first attempt reached the server but the guard's
            # phone never got the response before losing signal), return that
            # scan's result instead of recording a second, phantom patrol pass.
            client_scan_id = data.get('client_scan_id')
            if client_scan_id:
                existing = R(db.execute('SELECT id, distance_m FROM checkpoint_scans WHERE client_scan_id=?',
                                        (client_scan_id,)).fetchone())
                if existing:
                    db.close()
                    self.send_json({'ok':True,'id':existing['id'],
                                    'distance_m':round(existing['distance_m'],1)}, 200); return
            cp = R(db.execute('SELECT * FROM checkpoints WHERE id=? AND active=1',
                              (data['checkpoint_id'],)).fetchone())
            if not cp:
                db.close(); self.err('Checkpoint not found', 404); return
            lat, lng = float(data['lat']), float(data['lng'])
            dist = haversine_m(cp['lat'], cp['lng'], lat, lng)
            radius = cp.get('radius_m') or 40
            if dist > radius:
                db.close()
                self.err(f"You must be within {radius}m of '{cp['name']}' to check in. "
                         f"You are currently {int(dist)}m away.", 403); return
            scan_id = str(uuid.uuid4())
            try:
                db.execute('''INSERT INTO checkpoint_scans
                    (id,checkpoint_id,checkpoint_name,guard_id,site_id,lat,lng,distance_m,client_scan_id)
                    VALUES (?,?,?,?,?,?,?,?,?)''',
                    (scan_id, cp['id'], cp['name'], gsx['guard_id'], cp['site_id'], lat, lng, dist, client_scan_id))
            except sqlite3.IntegrityError:
                # Two replays of the same offline-queued scan raced each other
                # past the existence check above — the other one won, so
                # return its result instead of erroring the guard's retry.
                existing = R(db.execute('SELECT id, distance_m FROM checkpoint_scans WHERE client_scan_id=?',
                                        (client_scan_id,)).fetchone())
                db.close()
                self.send_json({'ok':True,'id':existing['id'],
                                'distance_m':round(existing['distance_m'],1)}, 200); return
            audit(db, {'admin_id':gsx['guard_id'],'name':gsx['name']}, 'GUARD_CHECKPOINT_SCAN', cp['name'])
            db.commit(); db.close()
            self.send_json({'ok':True,'id':scan_id,'distance_m':round(dist,1)}, 201); return

        if path == '/api/guard/incidents':
            for f in ['site_id','type']:
                if not data.get(f): self.err(f'{f} required'); return
            try:
                photo = save_uploaded_photo(data)
            except ValueError as e:
                self.err(str(e)); return
            iid = str(uuid.uuid4()); db = get_db()
            db.execute('''INSERT INTO incidents (id,guard_id,site_id,type,description,photo_filename,lat,lng)
                          VALUES (?,?,?,?,?,?,?,?)''',
                       (iid, gsx['guard_id'], data['site_id'], data['type'],
                        data.get('description',''), photo, data.get('lat'), data.get('lng')))
            audit(db, {'admin_id':gsx['guard_id'],'name':gsx['name']}, 'GUARD_INCIDENT_REPORT', data['type'])
            db.commit(); db.close()
            self.send_json({'id':iid,'message':'Incident reported.'}, 201); return

        # Mirrors the admin "Set Availability" modal's three states, but only
        # ever touches this guard's own record for this one date (never a
        # multi-day admin-created block on a different date it might overlap).
        if path == '/api/guard/availability':
            if not data.get('date') or not data.get('mode'):
                self.err('date and mode required'); return
            if data['mode'] not in ('free','partial','off'):
                self.err("mode must be 'free', 'partial', or 'off'"); return
            if data['mode']=='partial' and not data.get('available_from'):
                self.err('available_from required for a partial day'); return
            db = get_db()
            date = data['date']
            # Same simplification the admin editor already makes: the record(s)
            # covering this date are replaced wholesale, not split around it.
            db.execute('DELETE FROM guard_leave WHERE guard_id=? AND start_date<=? AND end_date>=?',
                       (gsx['guard_id'], date, date))
            if data['mode'] != 'free':
                db.execute('''INSERT INTO guard_leave (id,guard_id,leave_type,start_date,end_date,notes,available_from)
                              VALUES (?,?,?,?,?,?,?)''',
                           (str(uuid.uuid4()), gsx['guard_id'],
                            'Partial Availability' if data['mode']=='partial' else 'Fixed Leave',
                            date, date, 'Set by guard from the Guard Portal',
                            data.get('available_from','') if data['mode']=='partial' else ''))
            db.execute('UPDATE guards SET availability_confirmed_at=? WHERE id=?',
                       (datetime.now().isoformat(), gsx['guard_id']))
            audit(db, {'admin_id':gsx['guard_id'],'name':gsx['name']}, 'GUARD_AVAILABILITY_SET',
                  f"{date}: {data['mode']}" + (f" from {data.get('available_from')}" if data['mode']=='partial' else ''))
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        # Self-service leave over a date RANGE — e.g. a month off — instead of
        # the day-by-day picker above, which would otherwise need one tap per
        # day for anything longer than a week or two. Same guard_leave table
        # and 'Fixed Leave' type the admin side already writes, so both show
        # up identically everywhere availability is read (the roster board,
        # the admin Leave subtab, shift-conflict checks).
        if path == '/api/guard/leave':
            for f in ('start_date','end_date'):
                if not data.get(f): self.err(f'{f} required'); return
            if data['end_date'] < data['start_date']:
                self.err('End date must be on or after the start date'); return
            db = get_db()
            # Same "replace wholesale" simplification as the single-day
            # picker — clears any day-by-day entries this range now covers,
            # rather than leaving stray overlapping records behind.
            db.execute('DELETE FROM guard_leave WHERE guard_id=? AND start_date<=? AND end_date>=?',
                       (gsx['guard_id'], data['end_date'], data['start_date']))
            lid = str(uuid.uuid4())
            db.execute('''INSERT INTO guard_leave (id,guard_id,leave_type,start_date,end_date,notes)
                          VALUES (?,?,?,?,?,?)''',
                       (lid, gsx['guard_id'], 'Fixed Leave', data['start_date'], data['end_date'],
                        (data.get('notes') or '').strip()[:500]))
            audit(db, {'admin_id':gsx['guard_id'],'name':gsx['name']}, 'GUARD_LEAVE_REQUEST',
                  f"{data['start_date']}~{data['end_date']}")
            db.commit()
            row = R(db.execute('SELECT * FROM guard_leave WHERE id=?', (lid,)).fetchone())
            db.close(); self.send_json(row, 201); return

        # Just refreshes the "last updated" signal the admin board uses to
        # flag stale data, without writing a leave record.
        if path == '/api/guard/availability/confirm':
            db = get_db()
            db.execute('UPDATE guards SET availability_confirmed_at=? WHERE id=?',
                       (datetime.now().isoformat(), gsx['guard_id']))
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        if path == '/api/guard/photo':
            try:
                new_photo = save_uploaded_photo(data)
            except ValueError as e:
                self.err(str(e)); return
            if not new_photo:
                self.err('photo_b64 and photo_ext required'); return
            db = get_db()
            old = R(db.execute('SELECT photo_filename FROM guards WHERE id=?', (gsx['guard_id'],)).fetchone())
            db.execute('UPDATE guards SET photo_filename=? WHERE id=?', (new_photo, gsx['guard_id']))
            audit(db, {'admin_id':gsx['guard_id'],'name':gsx['name']}, 'GUARD_PHOTO_SET', gsx['name'])
            db.commit(); db.close()
            if old and old['photo_filename']:
                try: os.remove(os.path.join(UPLOADS_PATH, old['photo_filename']))
                except OSError: pass
            self.send_json({'ok':True, 'photo_filename':new_photo}); return

        if path == '/api/guard/tickets':
            category = data.get('category')
            body = (data.get('body') or '').strip()
            if category not in TICKET_CATEGORIES:
                self.err('Invalid category'); return
            if not body:
                self.err('body required'); return
            db = get_db()
            mid = str(uuid.uuid4())
            db.execute('INSERT INTO messages (id,guard_id,sender,sender_name,body) VALUES (?,?,?,?,?)',
                       (mid, gsx['guard_id'], 'guard', gsx['name'], body))
            # Atomically claim the next ticket number: one UPDATE...RETURNING
            # under SQLite's write lock, so two guards submitting at the same
            # moment (server is threaded) can never claim the same number.
            ticket_row = R(db.execute(
                'UPDATE ticket_counter SET next_number=next_number+1 WHERE id=1 RETURNING next_number-1 AS n').fetchone())
            ticket_number = ticket_row['n']
            now = datetime.now().isoformat()
            # A categorized ticket always goes straight to admin — no FAQ
            # auto-match here, unlike a plain follow-up message. The guard
            # already picked a category and wrote details expecting a human
            # to look at it, not an instant bot answer.
            db.execute('''INSERT INTO guard_query_status (guard_id,status,ticket_number,category,updated_at,updated_by)
                          VALUES (?,?,?,?,?,?)
                          ON CONFLICT(guard_id) DO UPDATE SET status=excluded.status,
                              ticket_number=excluded.ticket_number, category=excluded.category,
                              updated_at=excluded.updated_at, updated_by=excluded.updated_by''',
                       (gsx['guard_id'], 'open', ticket_number, category, now, gsx['name']))
            audit(db, {'admin_id':'','name':gsx['name']}, 'TICKET_CREATED',
                  f"#{ticket_number} ({TICKET_CATEGORIES[category]}) by {gsx['name']}")
            db.commit(); db.close()
            self.send_json({'id':mid,'ok':True,'ticket_number':ticket_number}, 201); return

        if path == '/api/guard/messages':
            if not (data.get('body') or '').strip():
                self.err('body required'); return
            db = get_db()
            body = data['body'].strip()
            mid = str(uuid.uuid4())
            db.execute('INSERT INTO messages (id,guard_id,sender,sender_name,body) VALUES (?,?,?,?,?)',
                       (mid, gsx['guard_id'], 'guard', gsx['name'], body))
            # FAQ auto-responder: if the message matches a known question,
            # answer instantly and mark it handled instead of leaving it for
            # admin to triage.
            faq = match_faq(db, body)
            now = datetime.now().isoformat()
            if faq:
                db.execute('UPDATE messages SET read_at=? WHERE id=?', (now, mid))
                db.execute('INSERT INTO messages (id,guard_id,sender,sender_name,body) VALUES (?,?,?,?,?)',
                           (str(uuid.uuid4()), gsx['guard_id'], 'admin', 'FAQ Auto-Reply', faq['answer']))
                audit(db, {'admin_id':'','name':'FAQ Auto-Reply'}, 'FAQ_AUTO_REPLY',
                      f"to {gsx['name']}: matched \"{faq['question']}\"")
            # Any new guard message reopens the query. An FAQ match gets
            # 'noted' rather than 'resolved' — some FAQ answers are genuine
            # answers (pay dates, etc.) but others are just a redirect
            # ("message the office to arrange a swap"), which isn't actually
            # resolved; an admin decides that explicitly.
            db.execute('''INSERT INTO guard_query_status (guard_id,status,updated_at,updated_by) VALUES (?,?,?,?)
                          ON CONFLICT(guard_id) DO UPDATE SET status=excluded.status,
                              updated_at=excluded.updated_at, updated_by=excluded.updated_by''',
                       (gsx['guard_id'], 'noted' if faq else 'open', now,
                        'FAQ Auto-Reply' if faq else gsx['name']))
            db.commit(); db.close()
            self.send_json({'id':mid,'ok':True,'auto_replied':bool(faq)}, 201); return

        if path == '/api/guard/messages/clear':
            db = get_db()
            # Must use SQLite's own CURRENT_TIMESTAMP (not Python's isoformat())
            # so this compares correctly against messages.created_at, which is
            # stamped the same way — different formats would compare as plain
            # strings and silently never match.
            db.execute('UPDATE guards SET messages_cleared_before=CURRENT_TIMESTAMP WHERE id=?',
                       (gsx['guard_id'],))
            db.execute('DELETE FROM guard_query_status WHERE guard_id=?', (gsx['guard_id'],))
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        if path == '/api/guard/messages/read':
            db = get_db()
            db.execute("UPDATE messages SET read_at=? WHERE guard_id=? AND sender='admin' AND read_at IS NULL",
                       (datetime.now().isoformat(), gsx['guard_id']))
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        if path == '/api/guard/reminders/seen':
            rid = data.get('id')
            if rid:
                db = get_db()
                db.execute("UPDATE reminders SET seen_at=? WHERE id=? AND guard_id=?",
                           (datetime.now().isoformat(), rid, gsx['guard_id']))
                db.commit(); db.close()
            self.send_json({'ok':True}); return

        # Clock in / out of a scheduled shift, GPS-gated. The shift must
        # actually belong to this session's guard — never trusted from the body.
        m_ci = re.match(r'^/api/guard/shifts/([^/]+)/clock-in$', path)
        if m_ci:
            db = get_db()
            sh = R(db.execute('''SELECT sh.*, s.lat as site_lat, s.lng as site_lng,
                                  s.geofence_radius, s.name as site_name
                                  FROM shifts sh JOIN sites s ON s.id=sh.site_id WHERE sh.id=?''',
                              (m_ci.group(1),)).fetchone())
            if not sh: db.close(); self.err('Shift not found', 404); return
            if sh['guard_id'] != gsx['guard_id']: db.close(); self.err('This shift is not assigned to you', 403); return
            if sh['cancelled']: db.close(); self.err('This shift has been cancelled', 400); return
            if sh['clock_in_at']: db.close(); self.err('Already clocked in to this shift', 400); return
            # A guard must sign every mandatory policy before their FIRST
            # clock-in — checked here, not just hinted at client-side, since
            # this is the actual commencement of a shift. Client UI (the
            # Shift tab gate, the Policies list) exists to get a guard here
            # informed, not to be the enforcement itself.
            unsigned = RL(db.execute('''
                SELECT p.title FROM policies p
                WHERE p.active=1 AND p.mandatory=1
                  AND NOT EXISTS (SELECT 1 FROM policy_signatures ps WHERE ps.policy_id=p.id AND ps.guard_id=?)
            ''', (gsx['guard_id'],)).fetchall())
            if unsigned:
                db.close()
                titles = ', '.join(p['title'] for p in unsigned)
                self.err(f"Sign the following polic{'y' if len(unsigned)==1 else 'ies'} before you can clock in: {titles}", 403)
                return
            lat = lng = dist = None
            verified = 0
            if sh['site_lat'] is not None and sh['site_lng'] is not None:
                if data.get('lat') is None or data.get('lng') is None:
                    db.close(); self.err('Location access is required to clock in at this site.', 403); return
                lat, lng = float(data['lat']), float(data['lng'])
                radius = sh['geofence_radius'] or 200
                dist = haversine_m(sh['site_lat'], sh['site_lng'], lat, lng)
                if dist > radius:
                    db.close()
                    self.err(f"You must be within {radius}m of {sh['site_name']} to clock in. "
                             f"You are currently {int(dist)}m away.", 403); return
                verified = 1
            db.execute('''UPDATE shifts SET clock_in_at=?, clock_in_lat=?, clock_in_lng=?, clock_in_verified=?
                          WHERE id=?''', (datetime.now().isoformat(), lat, lng, verified, m_ci.group(1)))
            audit(db, {'admin_id':gsx['guard_id'],'name':gsx['name']}, 'GUARD_CLOCK_IN', sh['site_name'])
            db.commit()
            row = with_shift_status([R(db.execute('''SELECT sh.*, g.name as guard_name, s.name as site_name
                FROM shifts sh JOIN guards g ON g.id=sh.guard_id JOIN sites s ON s.id=sh.site_id
                WHERE sh.id=?''', (m_ci.group(1),)).fetchone())])[0]
            db.close(); self.send_json(row); return

        m_co = re.match(r'^/api/guard/shifts/([^/]+)/clock-out$', path)
        if m_co:
            db = get_db()
            sh = R(db.execute('''SELECT sh.*, s.lat as site_lat, s.lng as site_lng,
                                  s.geofence_radius, s.name as site_name
                                  FROM shifts sh JOIN sites s ON s.id=sh.site_id WHERE sh.id=?''',
                              (m_co.group(1),)).fetchone())
            if not sh: db.close(); self.err('Shift not found', 404); return
            if sh['guard_id'] != gsx['guard_id']: db.close(); self.err('This shift is not assigned to you', 403); return
            if not sh['clock_in_at']: db.close(); self.err('You have not clocked in to this shift yet', 400); return
            if sh['clock_out_at']: db.close(); self.err('Already clocked out of this shift', 400); return
            lat = lng = dist = None
            verified = 0
            if sh['site_lat'] is not None and sh['site_lng'] is not None:
                if data.get('lat') is None or data.get('lng') is None:
                    db.close(); self.err('Location access is required to clock out at this site.', 403); return
                lat, lng = float(data['lat']), float(data['lng'])
                radius = sh['geofence_radius'] or 200
                dist = haversine_m(sh['site_lat'], sh['site_lng'], lat, lng)
                if dist > radius:
                    db.close()
                    self.err(f"You must be within {radius}m of {sh['site_name']} to clock out. "
                             f"You are currently {int(dist)}m away.", 403); return
                verified = 1
            now = datetime.now()
            clock_in_dt = datetime.fromisoformat(sh['clock_in_at'])
            break_secs = sh['break_seconds'] or 0
            if sh['break_started_at']:
                # Guard forgot to end their break before clocking out — count it
                # through to now rather than leaving it open indefinitely.
                break_secs += int((now - datetime.fromisoformat(sh['break_started_at'])).total_seconds())
            total_hours = round(max(0, (now - clock_in_dt).total_seconds() - break_secs) / 3600, 2)
            try:
                photo = save_uploaded_photo(data)
            except ValueError as e:
                db.close(); self.err(str(e)); return
            sub_id = str(uuid.uuid4())
            location_verified = 1 if (sh['clock_in_verified'] and verified) else 0
            db.execute('''INSERT INTO submissions
                (id,guard_id,site_id,shift_date,start_time,end_time,total_hours,notes,photo_filename,
                 lat,lng,distance_m,location_verified)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                (sub_id, sh['guard_id'], sh['site_id'], sh['shift_date'],
                 clock_in_dt.strftime('%H:%M'), now.strftime('%H:%M'), total_hours,
                 data.get('notes',''), photo, lat, lng, dist, location_verified))
            db.execute('''UPDATE shifts SET clock_out_at=?, clock_out_lat=?, clock_out_lng=?,
                          clock_out_verified=?, submission_id=? WHERE id=?''',
                       (now.isoformat(), lat, lng, verified, sub_id, m_co.group(1)))
            audit(db, {'admin_id':gsx['guard_id'],'name':gsx['name']}, 'GUARD_CLOCK_OUT',
                  f"{sh['site_name']} · {total_hours}h")
            db.commit()
            row = with_shift_status([R(db.execute('''SELECT sh.*, g.name as guard_name, s.name as site_name
                FROM shifts sh JOIN guards g ON g.id=sh.guard_id JOIN sites s ON s.id=sh.site_id
                WHERE sh.id=?''', (m_co.group(1),)).fetchone())])[0]
            db.close(); self.send_json({**row, 'submission_id': sub_id, 'total_hours': total_hours}); return

        if path == '/api/guard/break':
            shift_id = data.get('shift_id')
            action = data.get('action')
            if action not in ('start', 'end'):
                self.err("action must be 'start' or 'end'", 400); return
            db = get_db()
            sh = R(db.execute('SELECT * FROM shifts WHERE id=?', (shift_id,)).fetchone())
            if not sh: db.close(); self.err('Shift not found', 404); return
            if sh['guard_id'] != gsx['guard_id']: db.close(); self.err('This shift is not assigned to you', 403); return
            if not sh['clock_in_at'] or sh['clock_out_at']:
                db.close(); self.err('You must be clocked in to take a break', 400); return
            if action == 'start':
                if sh['break_started_at']: db.close(); self.err('Already on break', 400); return
                db.execute('UPDATE shifts SET break_started_at=? WHERE id=?', (datetime.now().isoformat(), shift_id))
            else:
                if not sh['break_started_at']: db.close(); self.err('Not currently on break', 400); return
                started = datetime.fromisoformat(sh['break_started_at'])
                elapsed = max(0, int((datetime.now() - started).total_seconds()))
                db.execute('UPDATE shifts SET break_seconds=COALESCE(break_seconds,0)+?, break_started_at=NULL WHERE id=?',
                           (elapsed, shift_id))
            db.commit()
            row = R(db.execute('SELECT break_started_at, break_seconds FROM shifts WHERE id=?', (shift_id,)).fetchone())
            db.close(); self.send_json(dict(row)); return

        m_sign = re.match(r'^/api/guard/policies/([^/]+)/sign$', path)
        if m_sign:
            signed_name = (data.get('signed_name') or '').strip()
            if not signed_name:
                self.err('Type your full name to sign'); return
            db = get_db()
            policy = R(db.execute('SELECT id,title FROM policies WHERE id=? AND active=1', (m_sign.group(1),)).fetchone())
            if not policy: db.close(); self.err('Policy not found', 404); return
            existing = R(db.execute('SELECT * FROM policy_signatures WHERE policy_id=? AND guard_id=?',
                                     (policy['id'], gsx['guard_id'])).fetchone())
            if not existing:
                db.execute('''INSERT INTO policy_signatures (id,policy_id,guard_id,signed_name)
                              VALUES (?,?,?,?)''', (str(uuid.uuid4()), policy['id'], gsx['guard_id'], signed_name))
                audit(db, {'admin_id':gsx['guard_id'],'name':gsx['name']}, 'POLICY_SIGNED', policy['title'])
                db.commit()
            row = R(db.execute('SELECT * FROM policy_signatures WHERE policy_id=? AND guard_id=?',
                                (policy['id'], gsx['guard_id'])).fetchone())
            db.close(); self.send_json(row, 201); return

        if guard_path:
            self.send_response(404); self.end_headers(); return

        # ── First-login password setup — available to any authenticated role ────
        if path == '/api/setup-password':
            s = self.get_session()
            if not s: self.err('Unauthorized', 401); return
            if not s.get('must_change_password'):
                self.err('No password change required for this session', 400); return
            new_pw  = data.get('new_password', '')
            conf_pw = data.get('confirm_password', '')
            if len(new_pw) < 6:
                self.err('Password must be at least 6 characters', 400); return
            if new_pw != conf_pw:
                self.err('Passwords do not match', 400); return
            h, salt = hash_password(new_pw)
            db = get_db()
            db.execute('UPDATE admins SET password_hash=?, salt=?, must_change_password=0 WHERE id=?',
                       (h, salt, s['admin_id']))
            audit(db, s, 'PASSWORD_SETUP_COMPLETE')
            mfa_on = bool(R(db.execute('SELECT mfa_enabled FROM admins WHERE id=?', (s['admin_id'],)).fetchone()).get('mfa_enabled', 0))
            db.commit(); db.close()
            # Upgrade session to full access — unless this account also has 2FA
            # on (e.g. a password reset didn't touch it), in which case a fresh
            # password still isn't enough on its own.
            s['must_change_password'] = False
            if mfa_on:
                s['mfa_pending'] = True
                persist_session(sessions, self.headers.get('X-Auth-Token',''), s)
                self.send_json({'mfa_required': True, 'token': self.headers.get('X-Auth-Token','')}); return
            persist_session(sessions, self.headers.get('X-Auth-Token',''), s)
            db = get_db()
            db.execute('UPDATE admins SET last_login=? WHERE id=?',
                       (datetime.now().isoformat(), s['admin_id']))
            audit(db, s, 'LOGIN'); db.commit(); db.close()
            self.send_json({'token': self.headers.get('X-Auth-Token',''),
                            'id': s['admin_id'], 'name': s['name'],
                            'role': s['role'], 'company': COMPANY_NAME}); return

        # ── Second factor — completes a login that came back mfa_required ───────
        # Uses get_session() directly, not require_admin(), for the same reason
        # /api/setup-password does: this IS the endpoint that clears the pending
        # flag, so it has to be reachable by a session still carrying it.
        if path == '/api/mfa/login-verify':
            s = self.get_session()
            if not s: self.err('Unauthorized', 401); return
            if not s.get('mfa_pending'):
                self.err('No two-factor verification required for this session', 400); return
            ip = self.client_ip()
            if login_rate_limited(ip):
                self.err('Too many failed attempts. Please try again in a few minutes.', 429); return
            db = get_db()
            row = R(db.execute('SELECT mfa_secret, mfa_backup_codes FROM admins WHERE id=?',
                                (s['admin_id'],)).fetchone())
            ok = False
            used_backup = False
            code = (data.get('code') or '').strip()
            backup_code = (data.get('backup_code') or '').strip()
            if code and row and totp_verify(row['mfa_secret'], code):
                ok = True
            elif backup_code:
                codes = json.loads(row['mfa_backup_codes'] or '[]') if row else []
                for c in codes:
                    if not c.get('used') and verify_password(backup_code, c['hash'], c['salt']):
                        c['used'] = True; ok = True; used_backup = True; break
                if ok:
                    db.execute('UPDATE admins SET mfa_backup_codes=? WHERE id=?',
                               (json.dumps(codes), s['admin_id']))
            if not ok:
                record_login_failure(ip)
                db.close(); self.err('Invalid code', 401); return
            record_login_success(ip)
            s['mfa_pending'] = False
            persist_session(sessions, self.headers.get('X-Auth-Token',''), s)
            db.execute('UPDATE admins SET last_login=? WHERE id=?',
                       (datetime.now().isoformat(), s['admin_id']))
            audit(db, s, 'LOGIN' + (' (backup code used)' if used_backup else ''))
            db.commit(); db.close()
            self.send_json({'token': self.headers.get('X-Auth-Token',''),
                            'id': s['admin_id'], 'name': s['name'],
                            'role': s['role'], 'company': COMPANY_NAME}); return

        # ── Admin-only below ──
        s = self.require_admin()
        if s is None: return

        # Two-factor auth: self-service enroll / confirm / disable / regenerate.
        # All scoped to the caller's own account — an admin manages their own
        # 2FA here, never someone else's (there's no "set up 2FA for another
        # admin" path, by design).
        if path == '/api/mfa/setup':
            secret = totp_new_secret()
            db = get_db()
            db.execute('UPDATE admins SET mfa_pending_secret=? WHERE id=?', (secret, s['admin_id']))
            db.commit(); db.close()
            label = quote(f"{COMPANY_NAME}:{s['email']}")
            issuer = quote(COMPANY_NAME)
            otpauth_url = f"otpauth://totp/{label}?secret={secret}&issuer={issuer}&digits=6&period=30"
            self.send_json({'secret': secret, 'otpauth_url': otpauth_url}); return

        if path == '/api/mfa/confirm':
            db = get_db()
            row = R(db.execute('SELECT mfa_pending_secret FROM admins WHERE id=?', (s['admin_id'],)).fetchone())
            pending_secret = row.get('mfa_pending_secret') if row else ''
            if not pending_secret:
                db.close(); self.err('No two-factor setup in progress — start again', 400); return
            if not totp_verify(pending_secret, data.get('code', '')):
                db.close(); self.err('Invalid code — check the time on your device and try again', 400); return
            plaintext, stored = generate_backup_codes()
            db.execute('''UPDATE admins SET mfa_secret=?, mfa_enabled=1, mfa_pending_secret='',
                          mfa_backup_codes=? WHERE id=?''',
                       (pending_secret, json.dumps(stored), s['admin_id']))
            audit(db, s, 'MFA_ENABLED'); db.commit(); db.close()
            self.send_json({'ok': True, 'backup_codes': plaintext}); return

        if path == '/api/mfa/disable':
            db = get_db()
            row = R(db.execute('SELECT password_hash, salt FROM admins WHERE id=?', (s['admin_id'],)).fetchone())
            if not row or not verify_password(data.get('password', ''), row['password_hash'], row['salt']):
                db.close(); self.err('Incorrect password', 401); return
            db.execute('''UPDATE admins SET mfa_enabled=0, mfa_secret='', mfa_pending_secret='',
                          mfa_backup_codes='' WHERE id=?''', (s['admin_id'],))
            audit(db, s, 'MFA_DISABLED'); db.commit(); db.close()
            self.send_json({'ok': True}); return

        if path == '/api/mfa/regenerate-backup-codes':
            db = get_db()
            row = R(db.execute('SELECT password_hash, salt, mfa_enabled FROM admins WHERE id=?',
                                (s['admin_id'],)).fetchone())
            if not row or not verify_password(data.get('password', ''), row['password_hash'], row['salt']):
                db.close(); self.err('Incorrect password', 401); return
            if not row.get('mfa_enabled'):
                db.close(); self.err('Two-factor authentication is not enabled', 400); return
            plaintext, stored = generate_backup_codes()
            db.execute('UPDATE admins SET mfa_backup_codes=? WHERE id=?', (json.dumps(stored), s['admin_id']))
            audit(db, s, 'MFA_BACKUP_CODES_REGENERATED'); db.commit(); db.close()
            self.send_json({'ok': True, 'backup_codes': plaintext}); return

        # Block must_change_password sessions from all other admin POST endpoints
        if s.get('must_change_password'):
            self.err('Please set your password before continuing', 403); return

        m_rot = re.match(r'^/api/submissions/([^/]+)/rotate$', path)
        if m_rot:
            s2 = self.require_admin('manager')
            if not s2: return
            if not PIL_OK: self.err('Image rotation requires Pillow. Run: pip install Pillow', 500); return
            degrees = int(data.get('degrees', 90))
            if degrees not in (90, 180, 270): self.err('degrees must be 90, 180 or 270'); return
            db = get_db()
            row = R(db.execute('SELECT photo_filename FROM submissions WHERE id=?',
                               (m_rot.group(1),)).fetchone())
            if not row or not row['photo_filename']:
                db.close(); self.err('No photo for this submission'); return
            fpath = os.path.join(UPLOADS_PATH, row['photo_filename'])
            if not os.path.exists(fpath):
                db.close(); self.err('Photo file not found on server'); return
            try:
                img = PILImage.open(fpath)
                rotated = img.rotate(-degrees, expand=True)
                rotated.save(fpath)
                audit(db, s, 'PHOTO_ROTATED', f"sub={m_rot.group(1)} {degrees}deg")
                db.commit()
            except Exception as e:
                db.close(); self.err(f'Rotation failed: {e}', 500); return
            db.close()
            self.send_json({'ok': True, 'filename': row['photo_filename']}); return

        if path == '/api/guards':
            s2 = self.require_admin('manager')
            if not s2: return
            if not data.get('name'): self.err('Name required'); return
            gid = str(uuid.uuid4()); db = get_db()
            try:
                db.execute('''INSERT INTO guards (id,name,license_number,base_rate,phone,email,notes,public_verify_token)
                              VALUES (?,?,?,?,?,?,?,?)''',
                           (gid,data['name'],data.get('license_number',''),
                            float(data.get('base_rate',0)),data.get('phone',''),
                            data.get('email',''),data.get('notes',''),secrets.token_urlsafe(24)))
            except sqlite3.IntegrityError:
                db.close(); self.err('Another guard already has that email address', 409); return
            db.commit()
            audit(db, s, 'GUARD_CREATE', data['name']); db.commit()
            g = no_secrets(R(db.execute('SELECT * FROM guards WHERE id=?',(gid,)).fetchone())); db.close()
            self.send_json(g, 201); return

        # Roster reconciliation against an external worked-shift record (e.g.
        # client invoices) when the app's own shift history doesn't cover the
        # window needed — the admin pastes in everyone who's actually worked
        # recently and this finds which currently-active guards match NONE of
        # them. Matching is deliberately permissive (exact normalized name,
        # then same tokens in any order, then a high-similarity fuzzy match)
        # since the point is to never falsely flag someone who did work — a
        # name that's merely *similar* to no one on the list is the only safe
        # thing to call a non-match. This never writes anything; the admin
        # reviews the result and deactivates via bulk-deactivate above.
        if path == '/api/guards/reconcile-by-name':
            s2 = self.require_admin('manager')
            if not s2: return
            worked = data.get('worked_names')
            if not isinstance(worked, list) or not worked: self.err('worked_names required'); return
            worked = [n for n in worked if isinstance(n, str) and n.strip()]
            if not worked: self.err('worked_names required'); return
            by_norm = {}
            by_tokens = {}
            for n in worked:
                by_norm.setdefault(_normalize_person_name(n), n)
                by_tokens.setdefault(_name_tokens(n), n)
            db = get_db()
            guards = RL(db.execute('SELECT id, name FROM guards WHERE active=1 ORDER BY name').fetchall())
            db.close()
            matched, unmatched = [], []
            used = set()
            for g in guards:
                gnorm = _normalize_person_name(g['name'])
                gtok = _name_tokens(g['name'])
                if gnorm in by_norm:
                    hit = by_norm[gnorm]; matched.append({'id': g['id'], 'name': g['name'], 'match_type': 'exact', 'matched_as': hit}); used.add(hit); continue
                if gtok and gtok in by_tokens:
                    hit = by_tokens[gtok]; matched.append({'id': g['id'], 'name': g['name'], 'match_type': 'same_words', 'matched_as': hit}); used.add(hit); continue
                best_score, best_hit = 0.0, None
                for n in worked:
                    score = difflib.SequenceMatcher(None, gnorm, _normalize_person_name(n)).ratio()
                    if score > best_score: best_score, best_hit = score, n
                if best_score >= 0.88:
                    matched.append({'id': g['id'], 'name': g['name'], 'match_type': 'fuzzy', 'matched_as': best_hit, 'score': round(best_score, 2)}); used.add(best_hit)
                else:
                    unmatched.append({'id': g['id'], 'name': g['name']})
            not_found_names = [n for n in worked if n not in used]
            self.send_json({'matched': matched, 'unmatched': unmatched, 'not_found_names': not_found_names}); return

        # Bulk deactivate from the client-inactivity-report tool above — never
        # a hard delete, so this is always reversible (flip 'active' back via
        # a normal guard edit) and never touches shift/pay/compliance history.
        if path == '/api/guards/bulk-deactivate':
            s2 = self.require_admin('manager')
            if not s2: return
            ids = data.get('guard_ids')
            if not isinstance(ids, list) or not ids: self.err('guard_ids required'); return
            reason = (data.get('reason') or '').strip()[:200]
            db = get_db()
            updated = 0
            for gid in ids:
                cur = db.execute('UPDATE guards SET active=0 WHERE id=? AND active=1', (gid,))
                if cur.rowcount:
                    updated += 1
                    audit(db, s2, 'GUARD_DEACTIVATE', f"{gid}" + (f": {reason}" if reason else ''))
            db.commit(); db.close()
            self.send_json({'ok': True, 'updated': updated}); return

        # Set/reset a guard's Guard Portal password — same idea as inviting an
        # admin: generate a temp password, force them to replace it on first
        # login, and hand the plaintext back once here (never stored) so it
        # can be emailed and/or shown to the admin to pass along by hand —
        # most guards don't have an email on file yet.
        m = re.match(r'^/api/guards/([^/]+)/reset-password$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            guard = R(db.execute('SELECT id,name,email FROM guards WHERE id=?', (m.group(1),)).fetchone())
            if not guard: db.close(); self.err('Guard not found', 404); return
            temp_pw = secrets.token_urlsafe(6)
            h, salt = hash_password(temp_pw)
            db.execute('UPDATE guards SET password_hash=?,salt=?,must_change_password=1 WHERE id=?',
                       (h, salt, guard['id']))
            audit(db, s2, 'GUARD_PASSWORD_RESET', guard['name']); db.commit(); db.close()
            emailed = False
            if guard.get('email'):
                emailed = send_email(
                    guard['email'],
                    f"Your {COMPANY_NAME} Guard Portal Password",
                    f"Hi {guard['name']},\n\n"
                    f"A temporary password has been set for your Guard Portal account.\n\n"
                    f"Login URL:          {APP_URL}\n"
                    f"Email:              {guard['email']}\n"
                    f"Temporary password: {temp_pw}\n\n"
                    f"IMPORTANT: You will be prompted to set your own password the first time you log in. "
                    f"Your temporary password will no longer work after that.\n\n"
                    f"— {COMPANY_NAME}"
                )
            self.send_json({'ok':True,'temp_password':temp_pw,'emailed':emailed}); return

        # Data retention (Privacy Act 1988 APP 11.2 / Health Records Act 2001
        # (Vic)) — de-identifies a departed guard's personal and health
        # information once it's genuinely no longer needed. Shift/submission
        # rows are kept (Fair Work Act s535 requires pay/hours records for 7
        # years regardless), but they stop being linked to an identifiable
        # person: name becomes a generic label, every other personal field —
        # contact details, licence number, blood type, next of kin, photo —
        # is cleared. Re-checks eligibility server-side rather than trusting
        # the candidate list the client saw, since the guard's status could
        # have changed since that page loaded. One-way: there is no undo.
        m = re.match(r'^/api/guards/([^/]+)/anonymize$', path)
        if m:
            s2 = self.require_admin('superadmin')
            if not s2: return
            db = get_db()
            guard = R(db.execute('SELECT * FROM guards WHERE id=?', (m.group(1),)).fetchone())
            if not guard: db.close(); self.err('Guard not found', 404); return
            if guard.get('active'):
                db.close(); self.err('Guard is still active — deactivate them first', 400); return
            if guard.get('anonymized_at'):
                db.close(); self.err('This guard has already been de-identified', 400); return
            last_shift = R(db.execute(
                'SELECT MAX(shift_date) as d FROM shifts WHERE guard_id=?', (guard['id'],)).fetchone())
            last_activity = (last_shift['d'] if last_shift else None) or (guard.get('created_at') or '')[:10]
            cutoff = (datetime.now() - timedelta(days=365*RETENTION_YEARS)).strftime('%Y-%m-%d')
            if not last_activity or last_activity >= cutoff:
                db.close()
                self.err(f'Not yet eligible — records must be at least {RETENTION_YEARS} years old '
                         f'(last activity: {last_activity or "unknown"})', 400); return
            original_name = guard['name']
            if guard.get('photo_filename'):
                try: os.remove(os.path.join(UPLOADS_PATH, guard['photo_filename']))
                except OSError: pass
            if guard.get('license_file'):
                try: os.remove(os.path.join(UPLOADS_PATH, guard['license_file']))
                except OSError: pass
            label = f"Former Guard ({guard.get('employee_no') or guard['id'][:8]})"
            db.execute('''UPDATE guards SET
                name=?, license_number='', phone='', email='', notes='', blood_type='',
                next_of_kin_name='', next_of_kin_phone='', license_state='', license_class='',
                license_file=NULL, photo_filename=NULL, public_verify_token=NULL,
                password_hash='', salt='', anonymized_at=?
                WHERE id=?''', (label, datetime.now().isoformat(), guard['id']))
            audit(db, s2, 'DATA_RETENTION_ANONYMIZED',
                  f"{original_name} (last activity {last_activity}, {RETENTION_YEARS}+ years ago)")
            db.commit(); db.close()
            self.send_json({'ok': True}); return

        # Records that an admin manually checked this guard's licence against
        # LARS (Victoria Police's register) — there's no public API for it, so
        # this is a checked-by-a-human timestamp, not a live verification.
        m = re.match(r'^/api/guards/([^/]+)/verify-license$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            guard = R(db.execute('SELECT id,name FROM guards WHERE id=?', (m.group(1),)).fetchone())
            if not guard: db.close(); self.err('Guard not found', 404); return
            now = datetime.now().isoformat()
            db.execute('UPDATE guards SET license_verified_at=?, license_verified_by=? WHERE id=?',
                       (now, s2['name'], m.group(1)))
            audit(db, s2, 'GUARD_LICENSE_VERIFIED', guard['name']); db.commit()
            g = no_secrets(R(db.execute('SELECT * FROM guards WHERE id=?',(m.group(1),)).fetchone()))
            db.close(); self.send_json(g); return

        # Invalidates the old QR code/link immediately (a new random token
        # means the old one 404s) — for a lost or compromised badge.
        m = re.match(r'^/api/guards/([^/]+)/regenerate-verify-token$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            guard = R(db.execute('SELECT id,name FROM guards WHERE id=?', (m.group(1),)).fetchone())
            if not guard: db.close(); self.err('Guard not found', 404); return
            db.execute('UPDATE guards SET public_verify_token=? WHERE id=?',
                       (secrets.token_urlsafe(24), m.group(1)))
            audit(db, s2, 'GUARD_VERIFY_TOKEN_REGENERATE', guard['name']); db.commit()
            g = no_secrets(R(db.execute('SELECT * FROM guards WHERE id=?',(m.group(1),)).fetchone()))
            db.close(); self.send_json(g); return

        m = re.match(r'^/api/panic-alerts/([^/]+)/resolve$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            alert = R(db.execute('SELECT * FROM panic_alerts WHERE id=?', (m.group(1),)).fetchone())
            if not alert: db.close(); self.err('Alert not found', 404); return
            db.execute('''UPDATE panic_alerts SET status='resolved', resolved_by=?, resolved_at=?, resolved_note=?
                          WHERE id=?''', (s2['name'], datetime.now().isoformat(), data.get('note',''), m.group(1)))
            audit(db, s2, 'PANIC_ALERT_RESOLVE', alert.get('guard_id','')); db.commit(); db.close()
            self.send_json({'ok':True}); return

        m = re.match(r'^/api/guards/([^/]+)/site-pref$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            site_id = data.get('site_id'); pref = data.get('pref') or ''
            if not site_id: self.err('site_id required'); return
            db = get_db()
            if pref in ('blacklist','preferred'):
                db.execute('''INSERT INTO guard_site_prefs (guard_id,site_id,pref) VALUES (?,?,?)
                              ON CONFLICT(guard_id,site_id) DO UPDATE SET pref=excluded.pref''',
                           (m.group(1), site_id, pref))
            else:
                db.execute('DELETE FROM guard_site_prefs WHERE guard_id=? AND site_id=?',
                           (m.group(1), site_id))
            audit(db, s, 'GUARD_SITE_PREF', f'{m.group(1)} site={site_id} pref={pref or "none"}')
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        m = re.match(r'^/api/guards/([^/]+)/blacklist-all$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            site_ids = [r[0] for r in db.execute('SELECT id FROM sites WHERE active=1').fetchall()]
            for sid in site_ids:
                db.execute('''INSERT INTO guard_site_prefs (guard_id,site_id,pref) VALUES (?,?,'blacklist')
                              ON CONFLICT(guard_id,site_id) DO UPDATE SET pref='blacklist' ''',
                           (m.group(1), sid))
            audit(db, s, 'GUARD_BLACKLIST_ALL', m.group(1)); db.commit(); db.close()
            self.send_json({'ok':True, 'count':len(site_ids)}); return

        m = re.match(r'^/api/guards/([^/]+)/compliance/([^/]+)/file$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            if not data.get('file_b64'): self.err('file_b64 required'); return
            ext = re.sub(r'[^a-zA-Z0-9]', '', data.get('ext','dat'))[:6] or 'dat'
            fname = f"compliance_{uuid.uuid4().hex}.{ext}"
            with open(os.path.join(UPLOADS_PATH, fname), 'wb') as f:
                f.write(base64.b64decode(data['file_b64']))
            db = get_db()
            db.execute('''INSERT INTO guard_compliance (id,guard_id,item_id,file_filename) VALUES (?,?,?,?)
                          ON CONFLICT(guard_id,item_id) DO UPDATE SET file_filename=excluded.file_filename''',
                       (str(uuid.uuid4()), m.group(1), m.group(2), fname))
            audit(db, s, 'COMPLIANCE_FILE', f'{m.group(1)} item={m.group(2)}'); db.commit(); db.close()
            self.send_json({'ok':True, 'filename':fname}); return

        m = re.match(r'^/api/guards/([^/]+)/license-file$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            if not data.get('file_b64'): self.err('file_b64 required'); return
            ext = re.sub(r'[^a-zA-Z0-9]', '', data.get('ext','dat'))[:6] or 'dat'
            fname = f"license_{uuid.uuid4().hex}.{ext}"
            with open(os.path.join(UPLOADS_PATH, fname), 'wb') as f:
                f.write(base64.b64decode(data['file_b64']))
            db = get_db()
            db.execute('UPDATE guards SET license_file=? WHERE id=?', (fname, m.group(1)))
            audit(db, s, 'LICENSE_FILE', m.group(1)); db.commit(); db.close()
            self.send_json({'ok':True, 'filename':fname}); return

        m = re.match(r'^/api/guards/([^/]+)/leave$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            for f in ('start_date','end_date'):
                if not data.get(f): self.err(f'{f} required'); return
            lid = str(uuid.uuid4()); db = get_db()
            avail_from = data.get('available_from','')
            db.execute('''INSERT INTO guard_leave (id,guard_id,leave_type,start_date,end_date,notes,available_from)
                          VALUES (?,?,?,?,?,?,?)''',
                       (lid, m.group(1), data.get('leave_type','Fixed Leave'),
                        data['start_date'], data['end_date'], data.get('notes',''), avail_from))
            audit(db, s, 'LEAVE_CREATE',
                  f'{m.group(1)} {data["start_date"]}~{data["end_date"]}'
                  + (f' (free from {avail_from})' if avail_from else '')); db.commit()
            row = R(db.execute('SELECT * FROM guard_leave WHERE id=?', (lid,)).fetchone())
            db.close(); self.send_json(row, 201); return

        if path == '/api/sites':
            s2 = self.require_admin('manager')
            if not s2: return
            if not data.get('name') or not data.get('client_name'):
                self.err('name and client_name required'); return
            sid = str(uuid.uuid4()); db = get_db()
            db.execute('''INSERT INTO sites
                (id,name,client_name,address,default_rate,contact_name,contact_phone,lat,lng,geofence_radius,
                 entry_point,parking_note,uniform_note,sign_in_method,bot_notes)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                       (sid,data['name'],data['client_name'],data.get('address',''),
                        float(data.get('default_rate',0)),
                        data.get('contact_name',''),data.get('contact_phone',''),
                        data.get('lat'), data.get('lng'), int(data.get('geofence_radius') or 200),
                        data.get('entry_point',''), data.get('parking_note',''),
                        data.get('uniform_note',''), data.get('sign_in_method',''), data.get('bot_notes','')))
            db.commit()
            audit(db, s, 'SITE_CREATE', data['name']); db.commit()
            site = R(db.execute('SELECT * FROM sites WHERE id=?',(sid,)).fetchone()); db.close()
            self.send_json(site, 201); return

        if path == '/api/checkpoints':
            s2 = self.require_admin('manager')
            if not s2: return
            for f in ['site_id','name','lat','lng']:
                if data.get(f) is None: self.err(f'{f} required'); return
            cid = str(uuid.uuid4()); db = get_db()
            db.execute('''INSERT INTO checkpoints (id,site_id,name,lat,lng,radius_m,sort_order)
                          VALUES (?,?,?,?,?,?,?)''',
                       (cid, data['site_id'], data['name'], float(data['lat']), float(data['lng']),
                        int(data.get('radius_m') or 40), int(data.get('sort_order') or 0)))
            audit(db, s, 'CHECKPOINT_CREATE', f"{data['name']} (site={data['site_id']})"); db.commit()
            cp = R(db.execute('SELECT * FROM checkpoints WHERE id=?',(cid,)).fetchone()); db.close()
            self.send_json(cp, 201); return

        if path == '/api/shifts':
            s2 = self.require_admin('manager')
            if not s2: return
            # end_time is optional: an empty end_time means "Required" (open-ended,
            # e.g. hospitality security running until the venue closes) — the
            # guard's actual worked hours still come from their real clock-out,
            # not this scheduled field.
            for f in ['guard_id','site_id','shift_date','start_time']:
                if not data.get(f): self.err(f'{f} required'); return
            shid = str(uuid.uuid4()); db = get_db()
            # Checked before the insert below adds this exact row, so it
            # reflects whether one was ALREADY there, not this one matching
            # itself.
            dup = duplicate_shift(db, data['guard_id'], data['site_id'], data['shift_date'], data['start_time'])
            db.execute('''INSERT INTO shifts (id,guard_id,site_id,shift_date,start_time,end_time,
                          position,notes,created_by,published) VALUES (?,?,?,?,?,?,?,?,?,0)''',
                       (shid, data['guard_id'], data['site_id'], data['shift_date'],
                        data['start_time'], data.get('end_time',''), data.get('position',''),
                        data.get('notes',''), s['name']))
            # Independent of whatever the modal warned about — a direct API
            # call wouldn't have shown that dialog at all — so this is the
            # authoritative record of the conflict, not just an echo of the UI.
            conflict = availability_conflict(db, data['guard_id'], data['shift_date'], data['start_time'])
            audit(db, s, 'SHIFT_CREATE',
                  f"{data['shift_date']} {data['start_time']}-{data.get('end_time') or 'Required'}"
                  + (f" (⚠ {conflict})" if conflict else '')
                  + (' (⚠ duplicate of an existing shift)' if dup else '')); db.commit()
            row = with_shift_status([R(db.execute('''SELECT sh.*, g.name as guard_name, s.name as site_name
                FROM shifts sh JOIN guards g ON g.id=sh.guard_id JOIN sites s ON s.id=sh.site_id
                WHERE sh.id=?''', (shid,)).fetchone())])[0]
            db.close(); self.send_json(row, 201); return

        if path == '/api/shifts/publish':
            s2 = self.require_admin('manager')
            if not s2: return
            date_from = data.get('date_from'); date_to = data.get('date_to')
            if not date_from or not date_to: self.err('date_from and date_to required'); return
            db = get_db()
            rows = RL(db.execute('''
                SELECT sh.*, g.name as guard_name, g.email as guard_email, s.name as site_name
                FROM shifts sh JOIN guards g ON g.id=sh.guard_id JOIN sites s ON s.id=sh.site_id
                WHERE sh.shift_date>=? AND sh.shift_date<=? AND sh.published=0 AND sh.cancelled=0
            ''', (date_from, date_to)).fetchall())
            if rows:
                db.execute('''UPDATE shifts SET published=1
                              WHERE shift_date>=? AND shift_date<=? AND published=0 AND cancelled=0''',
                           (date_from, date_to))
                audit(db, s, 'SHIFT_PUBLISH', f'{date_from}~{date_to} ({len(rows)} shifts)')
                db.commit()
            db.close()
            by_guard = {}
            for r in rows:
                by_guard.setdefault(r['guard_id'], {'name':r['guard_name'],'email':r['guard_email'],'shifts':[]})
                by_guard[r['guard_id']]['shifts'].append(r)
            notified = 0
            for gid_, g in by_guard.items():
                if g['email']:
                    lines = [f"- {sh['shift_date']} {sh['start_time']}-{sh['end_time'] or 'Required'} at {sh['site_name']}"
                             for sh in g['shifts']]
                    body = (f"Hi {g['name']},\n\nYour shifts for {date_from} to {date_to} have been "
                            f"published:\n\n" + "\n".join(lines) +
                            f"\n\nView your roster in the Guard Portal: {APP_URL}\n\n— {COMPANY_NAME}")
                    if send_email(g['email'], f'{COMPANY_NAME}: New shifts published', body):
                        notified += 1
                n = len(g['shifts'])
                send_push(gid_, 'New shift published',
                          f"{n} new shift{'s' if n>1 else ''} added to your roster", '/')
            self.send_json({'published': len(rows), 'notified': notified}); return

        if path == '/api/rates':
            s2 = self.require_admin('manager')
            if not s2: return
            if not data.get('guard_id') or not data.get('site_id'):
                self.err('guard_id and site_id required'); return
            db = get_db()
            db.execute('INSERT OR REPLACE INTO rates (guard_id,site_id,rate) VALUES (?,?,?)',
                       (data['guard_id'],data['site_id'],float(data.get('rate',0))))
            db.commit(); db.close(); self.send_json({'ok':True}); return

        if path == '/api/reminders':
            s2 = self.require_admin('manager')
            if not s2: return
            guard_ids = data.get('guard_ids',[])
            msg = data.get('message','Please submit your pending shift(s).')
            if not guard_ids: self.err('guard_ids required'); return
            db = get_db()
            for gid in guard_ids:
                db.execute('INSERT INTO reminders (id,guard_id,message) VALUES (?,?,?)',
                           (str(uuid.uuid4()),gid,msg))
            audit(db, s, 'REMINDERS_SENT', f'{len(guard_ids)} guards'); db.commit(); db.close()
            self.send_json({'ok':True,'sent':len(guard_ids)}); return

        if path == '/api/messages':
            s2 = self.require_admin('manager')
            if not s2: return
            if not data.get('guard_id') or not (data.get('body') or '').strip():
                self.err('guard_id and body required'); return
            db = get_db()
            guard = R(db.execute('SELECT id,name,email FROM guards WHERE id=?', (data['guard_id'],)).fetchone())
            if not guard: db.close(); self.err('Guard not found', 404); return
            mid = str(uuid.uuid4())
            db.execute('INSERT INTO messages (id,guard_id,sender,sender_name,body) VALUES (?,?,?,?,?)',
                       (mid, guard['id'], 'admin', s2['name'], data['body'].strip()))
            # A reply means someone's actively handling the guard's query —
            # bump status to In Progress unless it was already at a terminal
            # state the admin explicitly set (don't silently override that).
            prev = R(db.execute('SELECT status FROM guard_query_status WHERE guard_id=?', (guard['id'],)).fetchone())
            db.execute('''INSERT INTO guard_query_status (guard_id,status,updated_at,updated_by) VALUES (?,?,?,?)
                          ON CONFLICT(guard_id) DO UPDATE SET status='in_progress',
                              updated_at=excluded.updated_at, updated_by=excluded.updated_by
                          WHERE guard_query_status.status='open' ''',
                       (guard['id'], 'in_progress', datetime.now().isoformat(), s2['name']))
            audit(db, s2, 'MESSAGE_SEND', f"to {guard['name']}"); db.commit(); db.close()
            send_push(guard['id'], f'New message from {s2["name"]}', data['body'].strip()[:120], '/')
            # Only the guard's own query being reopened ('open') actually
            # bumps here — email that transition, but not a reply into a
            # thread already in_progress/resolved/noted/rejected (no change).
            if prev and prev['status'] == 'open':
                notify_guard_status_change(guard, 'in_progress')
            self.send_json({'id':mid,'ok':True}, 201); return

        if path == '/api/messages/status':
            s2 = self.require_admin('manager')
            if not s2: return
            status = data.get('status')
            if status not in ('open','in_progress','resolved','noted','rejected'):
                self.err('Invalid status'); return
            if not data.get('guard_id'): self.err('guard_id required'); return
            db = get_db()
            guard = R(db.execute('SELECT id,name,email FROM guards WHERE id=?', (data['guard_id'],)).fetchone())
            if not guard: db.close(); self.err('Guard not found', 404); return
            prev = R(db.execute('SELECT status FROM guard_query_status WHERE guard_id=?', (guard['id'],)).fetchone())
            now = datetime.now().isoformat()
            db.execute('''INSERT INTO guard_query_status (guard_id,status,updated_at,updated_by) VALUES (?,?,?,?)
                          ON CONFLICT(guard_id) DO UPDATE SET status=excluded.status,
                              updated_at=excluded.updated_at, updated_by=excluded.updated_by''',
                       (guard['id'], status, now, s2['name']))
            audit(db, s2, 'MESSAGE_STATUS_SET', f"{guard['name']} -> {status}")
            db.commit(); db.close()
            if not prev or prev['status'] != status:
                notify_guard_status_change(guard, status)
            self.send_json({'ok':True}); return

        if path == '/api/messages/read':
            if not data.get('guard_id'): self.err('guard_id required'); return
            db = get_db()
            db.execute("UPDATE messages SET read_at=? WHERE guard_id=? AND sender='guard' AND read_at IS NULL",
                       (datetime.now().isoformat(), data['guard_id']))
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        if path == '/api/faqs':
            s2 = self.require_admin('manager')
            if not s2: return
            for f in ['question','keywords','answer']:
                if not (data.get(f) or '').strip(): self.err(f'{f} required'); return
            db = get_db()
            fid = str(uuid.uuid4())
            n = db.execute('SELECT COUNT(*) FROM faqs').fetchone()[0]
            db.execute('INSERT INTO faqs (id,question,keywords,answer,sort_order) VALUES (?,?,?,?,?)',
                       (fid, data['question'].strip(), data['keywords'].strip(), data['answer'].strip(), n))
            audit(db, s2, 'FAQ_CREATE', data['question'].strip()); db.commit(); db.close()
            self.send_json({'id':fid,'ok':True}, 201); return

        if path == '/api/bot/knowledge-base':
            s2 = self.require_admin('manager')
            if not s2: return
            fields = data.get('fields')
            if not isinstance(fields, dict):
                self.err('fields (object of key->value) required'); return
            valid_keys = {k for _,k,_ in BOT_KB_FIELDS}
            db = get_db()
            now = datetime.now().isoformat()
            for key, value in fields.items():
                if key not in valid_keys: continue
                db.execute('''INSERT INTO bot_knowledge_base (key,value,updated_at,updated_by) VALUES (?,?,?,?)
                              ON CONFLICT(key) DO UPDATE SET value=excluded.value,
                                  updated_at=excluded.updated_at, updated_by=excluded.updated_by''',
                           (key, (value or '').strip(), now, s2['name']))
            audit(db, s2, 'BOT_KB_UPDATE', f"{len(fields)} field(s)"); db.commit(); db.close()
            self.send_json({'ok':True}); return

        if path == '/api/feature-flags':
            # Superadmin only — this gates real production behavior for
            # real users, not a config value a manager should be able to
            # flip. Upsert by key: posting an existing key updates it in
            # place rather than erroring, so the admin UI can just always
            # POST the whole edited row.
            s2 = self.require_admin('superadmin')
            if not s2: return
            key = (data.get('key') or '').strip()
            if not key: self.err('key required'); return
            if not re.fullmatch(r'[a-z][a-z0-9_]*', key):
                self.err('key must be lowercase snake_case (e.g. new_dashboard)'); return
            try:
                rollout_pct = int(data.get('rollout_pct', 100))
            except (TypeError, ValueError):
                self.err('rollout_pct must be a number'); return
            if not 0 <= rollout_pct <= 100:
                self.err('rollout_pct must be between 0 and 100'); return
            enabled = 1 if data.get('enabled') else 0
            description = (data.get('description') or '').strip()
            db = get_db()
            db.execute('''INSERT INTO feature_flags (key,enabled,rollout_pct,description,updated_at,updated_by)
                          VALUES (?,?,?,?,?,?)
                          ON CONFLICT(key) DO UPDATE SET enabled=excluded.enabled,
                              rollout_pct=excluded.rollout_pct, description=excluded.description,
                              updated_at=excluded.updated_at, updated_by=excluded.updated_by''',
                       (key, enabled, rollout_pct, description, datetime.now().isoformat(), s2['name']))
            audit(db, s2, 'FEATURE_FLAG_SET', f"{key}: enabled={bool(enabled)} rollout={rollout_pct}%")
            db.commit(); db.close()
            self.send_json({'ok': True}); return

        if path == '/api/policies':
            s2 = self.require_admin('manager')
            if not s2: return
            title = (data.get('title') or '').strip()
            if not title: self.err('title required'); return
            db = get_db()
            try:
                file_filename = save_uploaded_document(data) or ''
            except ValueError as e:
                db.close(); self.err(str(e)); return
            pid = str(uuid.uuid4())
            db.execute('''INSERT INTO policies (id,title,description,file_filename,mandatory,created_by)
                          VALUES (?,?,?,?,?,?)''',
                       (pid, title, (data.get('description') or '').strip(), file_filename,
                        1 if data.get('mandatory', True) else 0, s2['name']))
            audit(db, s2, 'POLICY_CREATE', title); db.commit()
            policy = R(db.execute('SELECT * FROM policies WHERE id=?', (pid,)).fetchone()); db.close()
            self.send_json(policy, 201); return

        m = re.match(r'^/api/ratings/guards/([^/]+)/notes$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            guard_id = m.group(1)
            category = data.get('category')
            note = (data.get('note') or '').strip()
            stars = data.get('stars')
            if category not in RATING_NOTE_LABELS:
                self.err(f"category must be one of: {', '.join(RATING_NOTE_LABELS)}"); return
            if not note:
                self.err('note required — the rating system never scores anything without a documented reason'); return
            if not isinstance(stars, int) or stars < 0 or stars > 10:
                self.err('stars required (0-10 half-star steps)'); return
            db = get_db()
            if not R(db.execute('SELECT id FROM guards WHERE id=?', (guard_id,)).fetchone()):
                db.close(); self.err('Guard not found', 404); return
            entry_date = data.get('entry_date') or datetime.now().strftime('%Y-%m-%d')
            nid = str(uuid.uuid4())
            db.execute('''INSERT INTO guard_rating_notes (id,guard_id,category,stars,note,source,entry_date,created_by)
                          VALUES (?,?,?,?,?,?,?,?)''',
                       (nid, guard_id, category, stars, note, (data.get('source') or '').strip(), entry_date, s2['name']))
            audit(db, s2, 'RATING_NOTE_ADD', f"{RATING_NOTE_LABELS[category]} for guard {guard_id}: {note[:80]}")
            db.commit(); db.close()
            self.send_json({'id': nid, 'ok': True}, 201); return

        if path == '/api/submissions/bulk':
            s2 = self.require_admin('manager')
            if not s2: return
            ids = data.get('ids',[]); action = data.get('action'); note = data.get('note','')
            if not ids or action not in ('approve','reject','delete'):
                self.err('ids and action required'); return
            if action == 'delete':
                # Same bar as the single delete — administrator and up.
                s3 = self.require_admin('administrator')
                if not s3: return
                db = get_db()
                n = delete_submissions(db, ids, s)
                db.commit(); db.close()
                self.send_json({'ok':True,'deleted':n}); return
            status = 'approved' if action == 'approve' else 'rejected'
            db = get_db()
            for sid in ids:
                db.execute('''UPDATE submissions SET status=?,admin_note=?,reviewed_by=?,reviewed_at=?
                              WHERE id=?''',
                           (status, note, s['name'], datetime.now().isoformat(), sid))
            audit(db, s, f'BULK_{action.upper()}', f'{len(ids)} submissions'); db.commit(); db.close()
            self.send_json({'ok':True,'updated':len(ids)}); return

        if path == '/api/logo':
            s2 = self.require_admin('manager')
            if not s2: return
            if not data.get('logo_b64') or not data.get('logo_ext'):
                self.err('logo_b64 and logo_ext required'); return
            ext = data['logo_ext'].lower().lstrip('.')
            if ext not in ['png','jpg','jpeg','gif','webp','svg']:
                self.err('Unsupported type'); return
            for oe in ['png','jpg','jpeg','gif','webp','svg']:
                op = os.path.join(UPLOADS_PATH,f'company_logo.{oe}')
                if os.path.exists(op): os.remove(op)
            with open(os.path.join(UPLOADS_PATH,f'company_logo.{ext}'),'wb') as f:
                f.write(base64.b64decode(data['logo_b64']))
            self.send_json({'ok':True}); return

        if path == '/api/admins':
            s2 = self.require_admin('administrator')
            if not s2: return
            requested_role = data.get('role','manager')
            # Administrator cannot create superadmin accounts
            if s2.get('role') == 'administrator' and requested_role == 'superadmin':
                self.err('Insufficient permissions to create superadmin', 403); return
            if not data.get('name') or not data.get('email') or not data.get('password'):
                self.err('name, email and password required'); return
            h, salt = hash_password(data['password'])
            aid = str(uuid.uuid4()); db = get_db()
            try:
                db.execute('''INSERT INTO admins (id,name,email,password_hash,salt,role,must_change_password)
                              VALUES (?,?,?,?,?,?,1)''',
                           (aid,data['name'],data['email'].lower(),h,salt,requested_role))
                if requested_role == 'client':
                    for site_id in (data.get('site_ids') or []):
                        db.execute('INSERT OR IGNORE INTO client_sites (admin_id,site_id) VALUES (?,?)',
                                   (aid, site_id))
                audit(db, s, 'ADMIN_CREATE', data['email']); db.commit()
                admin = R(db.execute(
                    'SELECT id,name,email,role,active,created_at FROM admins WHERE id=?',(aid,)).fetchone())
                db.close()
                # Send welcome email with temp credentials (optional — requires SMTP env vars)
                role_label = {'superadmin':'Super Admin','administrator':'Administrator',
                              'manager':'Manager','viewer':'Viewer'}.get(requested_role, requested_role)
                send_email(
                    data['email'].lower(),
                    f"Your {COMPANY_NAME} Account — Action Required",
                    f"Hi {data['name']},\n\n"
                    f"An admin account ({role_label}) has been created for you on the "
                    f"{COMPANY_NAME} Guard Management System.\n\n"
                    f"Login URL:          {APP_URL}\n"
                    f"Email:              {data['email']}\n"
                    f"Temporary password: {data['password']}\n\n"
                    f"IMPORTANT: You will be prompted to set your own password the first time you log in. "
                    f"Your temporary password will no longer work after that.\n\n"
                    f"— {COMPANY_NAME}"
                )
                self.send_json(admin, 201)
            except Exception as e:
                db.close(); self.err('Email already exists', 409)
            return

        if path == '/api/change-password':
            current = data.get('current_password','')
            new_pw  = data.get('new_password','')
            if not current or not new_pw: self.err('current and new password required'); return
            db = get_db()
            row = R(db.execute('SELECT * FROM admins WHERE id=?',(s['admin_id'],)).fetchone())
            if not verify_password(current, row['password_hash'], row['salt']):
                db.close(); self.err('Current password incorrect', 401); return
            h, salt = hash_password(new_pw)
            db.execute('UPDATE admins SET password_hash=?,salt=? WHERE id=?',
                       (h, salt, s['admin_id']))
            audit(db, s, 'PASSWORD_CHANGED'); db.commit(); db.close()
            self.send_json({'ok':True}); return

        self.send_response(404); self.end_headers()

    def do_PUT(self): self._dispatch('PUT', self._route_PUT)

    # ── PUT ────────────────────────────────────────────────────────────────────
    def _route_PUT(self):
        path = urlparse(self.path).path
        data = self.read_json()

        # ── Client portal: self-service site & shift editing — handled before
        # the blanket require_admin() below, which would otherwise reject a
        # client session outright (role=='client' is explicitly excluded from
        # admin routes) ──
        m = re.match(r'^/api/client/sites/([^/]+)$', path)
        if m:
            s3 = self.require_client()
            if s3 is None: return
            if m.group(1) not in self.client_site_ids(s3['admin_id']):
                self.err('Not your site', 403); return
            updates=[]; params=[]
            # Deliberately narrow: contact/location details only. Not the site
            # name (matching/reporting elsewhere key off it), not the billing
            # rate, not active/deactivate — those stay decisions for the
            # security company, not something a client toggles unilaterally.
            for f in ('address','contact_name','contact_phone'):
                if f in data: updates.append(f'{f}=?'); params.append(data[f])
            if updates:
                params.append(m.group(1))
                db = get_db()
                db.execute(f"UPDATE sites SET {','.join(updates)} WHERE id=?", params)
                audit(db, {'admin_id':s3['admin_id'],'name':s3['name']}, 'CLIENT_SITE_UPDATE', m.group(1))
                db.commit()
                row = R(db.execute('SELECT * FROM sites WHERE id=?', (m.group(1),)).fetchone())
                db.close(); self.send_json(row); return
            self.err('Nothing to update'); return

        m = re.match(r'^/api/client/shifts/([^/]+)$', path)
        if m:
            s3 = self.require_client()
            if s3 is None: return
            db = get_db()
            sh = R(db.execute('SELECT * FROM shifts WHERE id=?', (m.group(1),)).fetchone())
            if not sh or sh['site_id'] not in self.client_site_ids(s3['admin_id']):
                db.close(); self.err('Shift not found', 404); return
            if sh['cancelled']:
                db.close(); self.err('This shift has been cancelled', 400); return
            if sh.get('clock_in_at'):
                db.close(); self.err('This shift is already underway or completed — contact the office to change it', 400); return
            new_guard = data.get('guard_id', sh['guard_id'])
            new_date  = data.get('shift_date', sh['shift_date'])
            new_start = data.get('start_time', sh['start_time'])
            reassigned = (new_guard != sh['guard_id']) or (new_date != sh['shift_date']) or (new_start != sh['start_time'])
            if reassigned:
                if new_date < datetime.now().strftime('%Y-%m-%d'):
                    db.close(); self.err('Cannot move a shift into the past'); return
                eligible = {g['id'] for g in client_eligible_guards(db, sh['site_id'])}
                if new_guard not in eligible:
                    db.close(); self.err('That guard is not available to be booked at this site'); return
                conflict = availability_conflict(db, new_guard, new_date, new_start)
                if conflict:
                    db.close(); self.err(f'Cannot book this guard: {conflict}'); return
            updates = ['guard_id=?','shift_date=?','start_time=?']
            params = [new_guard, new_date, new_start]
            if 'end_time' in data: updates.append('end_time=?'); params.append(data['end_time'])
            if 'position' in data: updates.append('position=?'); params.append(data['position'])
            if 'notes' in data: updates.append('notes=?'); params.append(data['notes'])
            # A change that affects who/when needs the guard notified again —
            # same re-publish step a same-guard admin edit would trigger, so
            # this doesn't invent a second notification path.
            if reassigned: updates.append('published=0')
            params.append(m.group(1))
            db.execute(f"UPDATE shifts SET {','.join(updates)} WHERE id=?", params)
            audit(db, {'admin_id':s3['admin_id'],'name':s3['name']}, 'CLIENT_SHIFT_EDIT',
                  f"{m.group(1)}: guard {sh['guard_id']}→{new_guard}" if reassigned else m.group(1))
            db.commit()
            row = with_shift_status([R(db.execute('''SELECT sh.*, g.name as guard_name FROM shifts sh
                JOIN guards g ON g.id=sh.guard_id WHERE sh.id=?''', (m.group(1),)).fetchone())])[0]
            db.close(); self.send_json(row); return

        s = self.require_admin()
        if s is None: return
        if s.get('must_change_password'):
            self.err('Please set your password before continuing', 403); return

        m = re.match(r'^/api/faqs/([^/]+)$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            existing = R(db.execute('SELECT id FROM faqs WHERE id=?', (m.group(1),)).fetchone())
            if not existing: db.close(); self.err('FAQ not found', 404); return
            updates = []; params = []
            for field in ('question','keywords','answer'):
                if field in data:
                    updates.append(f'{field}=?'); params.append(data[field])
            if 'active' in data:
                updates.append('active=?'); params.append(1 if data['active'] else 0)
            if updates:
                params.append(m.group(1))
                db.execute(f"UPDATE faqs SET {','.join(updates)} WHERE id=?", params)
                audit(db, s2, 'FAQ_UPDATE', m.group(1)); db.commit()
            db.close(); self.send_json({'ok':True}); return

        m = re.match(r'^/api/submissions/([^/]+)$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            updates = []; params = []
            # Status change fields
            if 'status' in data:
                updates += ['status=?','reviewed_by=?','reviewed_at=?']
                params  += [data['status'], s['name'], datetime.now().isoformat()]
            if 'admin_note' in data:
                updates.append('admin_note=?'); params.append(data['admin_note'])
            # Editable hours fields (manager only)
            if 'total_hours' in data:
                updates.append('total_hours=?'); params.append(float(data['total_hours']))
            if 'start_time' in data:
                updates.append('start_time=?'); params.append(data['start_time'])
            if 'end_time' in data:
                updates.append('end_time=?'); params.append(data['end_time'])
            if 'shift_date' in data:
                updates.append('shift_date=?'); params.append(data['shift_date'])
            if 'notes' in data:
                updates.append('notes=?'); params.append(data['notes'])
            if updates:
                params.append(m.group(1))
                db.execute(f"UPDATE submissions SET {','.join(updates)} WHERE id=?", params)
                is_edit = any(k in data for k in ('total_hours','start_time','end_time','shift_date'))
                audit(db, s, 'SUB_EDITED' if is_edit else f"SUB_{data.get('status','UPDATED').upper()}", m.group(1))
                db.commit()
            row = R(db.execute('''SELECT sub.*,g.name as guard_name,s.name as site_name,s.client_name
                FROM submissions sub JOIN guards g ON g.id=sub.guard_id
                JOIN sites s ON s.id=sub.site_id WHERE sub.id=?''', (m.group(1),)).fetchone())
            db.close(); self.send_json(row); return

        m = re.match(r'^/api/guards/([^/]+)$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            updates=[]; params=[]
            for f in ('name','license_number','phone','email','notes','license_state',
                      'license_expiry','license_class','blood_type','next_of_kin_name',
                      'next_of_kin_phone','access_level','employee_no'):
                if f in data: updates.append(f'{f}=?'); params.append(data[f])
            # A verification only means anything for the details it was checked
            # against — if the licence number, state or expiry changes, the old
            # verification is stale and must not keep showing as current.
            if any(f in data for f in ('license_number','license_state','license_expiry')):
                updates.append('license_verified_at=?'); params.append(None)
                updates.append('license_verified_by=?'); params.append('')
            if 'base_rate' in data:
                updates.append('base_rate=?'); params.append(float(data['base_rate']))
            for f in ('active','hide_on_schedule','no_license_required',
                      'license_reminder_days','license_critical'):
                if f in data: updates.append(f'{f}=?'); params.append(int(data[f]))
            # Admin can set/replace a guard's profile photo directly (handy
            # before the guard has portal access), or clear it entirely.
            old_photo = None
            if data.get('photo_b64') and data.get('photo_ext'):
                try:
                    new_photo = save_uploaded_photo(data)
                except ValueError as e:
                    db.close(); self.err(str(e)); return
                old_photo = R(db.execute('SELECT photo_filename FROM guards WHERE id=?', (m.group(1),)).fetchone())
                old_photo = old_photo['photo_filename'] if old_photo else None
                updates.append('photo_filename=?'); params.append(new_photo)
            elif data.get('remove_photo'):
                old_photo = R(db.execute('SELECT photo_filename FROM guards WHERE id=?', (m.group(1),)).fetchone())
                old_photo = old_photo['photo_filename'] if old_photo else None
                updates.append('photo_filename=?'); params.append(None)
            if updates:
                params.append(m.group(1))
                try:
                    db.execute(f"UPDATE guards SET {','.join(updates)} WHERE id=?", params)
                except sqlite3.IntegrityError:
                    db.close(); self.err('Another guard already has that email address', 409); return
                if old_photo:
                    try: os.remove(os.path.join(UPLOADS_PATH, old_photo))
                    except OSError: pass
                audit(db, s, 'GUARD_UPDATE', m.group(1)); db.commit()
            g = no_secrets(R(db.execute('SELECT * FROM guards WHERE id=?',(m.group(1),)).fetchone()))
            db.close(); self.send_json(g); return

        m = re.match(r'^/api/guards/([^/]+)/compliance/([^/]+)$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            guard_id, item_id = m.group(1), m.group(2)
            fields = {}
            if 'checked' in data:          fields['checked']          = int(data['checked'])
            if 'reference_no' in data:     fields['reference_no']     = data['reference_no']
            if 'expiry_date' in data:      fields['expiry_date']      = data['expiry_date'] or None
            if 'reminder_days' in data:    fields['reminder_days']    = int(data['reminder_days'] or 60)
            if 'critical' in data:         fields['critical']         = int(data['critical'])
            if 'show_to_customer' in data: fields['show_to_customer'] = int(data['show_to_customer'])
            if not fields: self.err('No fields to update'); return
            db = get_db()
            cols = ','.join(fields.keys()); qs_ = ','.join('?'*len(fields))
            upd  = ','.join(f'{k}=excluded.{k}' for k in fields)
            db.execute(f'''INSERT INTO guard_compliance (id,guard_id,item_id,{cols})
                          VALUES (?,?,?,{qs_})
                          ON CONFLICT(guard_id,item_id) DO UPDATE SET {upd}''',
                       [str(uuid.uuid4()), guard_id, item_id] + list(fields.values()))
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        m = re.match(r'^/api/sites/([^/]+)$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            db.execute('''UPDATE sites SET name=?,client_name=?,address=?,default_rate=?,
                          contact_name=?,contact_phone=?,active=?,lat=?,lng=?,geofence_radius=?,
                          entry_point=?,parking_note=?,uniform_note=?,sign_in_method=?,bot_notes=? WHERE id=?''',
                       (data.get('name'),data.get('client_name'),data.get('address'),
                        float(data.get('default_rate',0)),data.get('contact_name'),
                        data.get('contact_phone'),int(data.get('active',1)),
                        data.get('lat'), data.get('lng'), int(data.get('geofence_radius') or 200),
                        data.get('entry_point',''), data.get('parking_note',''),
                        data.get('uniform_note',''), data.get('sign_in_method',''), data.get('bot_notes',''),
                        m.group(1)))
            db.commit()
            audit(db, s, 'SITE_UPDATE', data.get('name','')); db.commit()
            site = R(db.execute('SELECT * FROM sites WHERE id=?',(m.group(1),)).fetchone())
            db.close(); self.send_json(site); return

        m = re.match(r'^/api/applications/([^/]+)$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            if not R(db.execute('SELECT id FROM job_applications WHERE id=?', (m.group(1),)).fetchone()):
                db.close(); self.err('Application not found', 404); return
            status = data.get('status')
            if status not in ('new','reviewing','interview','hired','rejected'):
                db.close(); self.err('Invalid status'); return
            db.execute('UPDATE job_applications SET status=? WHERE id=?', (status, m.group(1)))
            audit(db, s2, 'APPLICATION_STATUS', status); db.commit()
            row = R(db.execute('SELECT * FROM job_applications WHERE id=?', (m.group(1),)).fetchone())
            db.close(); self.send_json(row); return

        m = re.match(r'^/api/policies/([^/]+)$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            if not R(db.execute('SELECT id FROM policies WHERE id=?', (m.group(1),)).fetchone()):
                db.close(); self.err('Policy not found', 404); return
            updates=[]; params=[]
            for f in ('title','description'):
                if f in data: updates.append(f'{f}=?'); params.append(data[f])
            if 'mandatory' in data: updates.append('mandatory=?'); params.append(1 if data['mandatory'] else 0)
            if 'active' in data: updates.append('active=?'); params.append(1 if data['active'] else 0)
            if data.get('file_b64'):
                try:
                    file_filename = save_uploaded_document(data)
                except ValueError as e:
                    db.close(); self.err(str(e)); return
                if file_filename: updates.append('file_filename=?'); params.append(file_filename)
            if updates:
                params.append(m.group(1))
                db.execute(f"UPDATE policies SET {','.join(updates)} WHERE id=?", params)
                audit(db, s2, 'POLICY_UPDATE', data.get('title','')); db.commit()
            policy = R(db.execute('SELECT * FROM policies WHERE id=?', (m.group(1),)).fetchone())
            db.close(); self.send_json(policy); return

        m = re.match(r'^/api/checkpoints/([^/]+)$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            db.execute('''UPDATE checkpoints SET name=?,lat=?,lng=?,radius_m=?,sort_order=?,active=?
                          WHERE id=?''',
                       (data.get('name'), float(data.get('lat',0)), float(data.get('lng',0)),
                        int(data.get('radius_m') or 40), int(data.get('sort_order') or 0),
                        int(data.get('active',1)), m.group(1)))
            db.commit()
            cp = R(db.execute('SELECT * FROM checkpoints WHERE id=?',(m.group(1),)).fetchone())
            db.close(); self.send_json(cp); return

        m = re.match(r'^/api/shifts/([^/]+)$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            updates=[]; params=[]
            for f in ('guard_id','site_id','shift_date','start_time','end_time','position','notes'):
                if f in data: updates.append(f'{f}=?'); params.append(data[f])
            if 'cancelled' in data: updates.append('cancelled=?'); params.append(int(data['cancelled']))
            if updates:
                params.append(m.group(1))
                db.execute(f"UPDATE shifts SET {','.join(updates)} WHERE id=?", params)
                note = ''
                # Skip the check on a plain cancellation — "cancelled this
                # shift (⚠ conflict)" isn't meaningful once it's cancelled.
                if data.get('cancelled') != 1:
                    row0 = R(db.execute('SELECT guard_id,shift_date,start_time FROM shifts WHERE id=?',
                                        (m.group(1),)).fetchone())
                    if row0:
                        conflict = availability_conflict(db, row0['guard_id'], row0['shift_date'], row0['start_time'])
                        if conflict: note = f' (⚠ {conflict})'
                audit(db, s, 'SHIFT_UPDATE', m.group(1) + note); db.commit()
            row = R(db.execute('''SELECT sh.*, g.name as guard_name, s.name as site_name
                FROM shifts sh JOIN guards g ON g.id=sh.guard_id JOIN sites s ON s.id=sh.site_id
                WHERE sh.id=?''', (m.group(1),)).fetchone())
            db.close()
            self.send_json(with_shift_status([row])[0] if row else None); return

        m = re.match(r'^/api/incidents/([^/]+)$', path)
        if m:
            s2 = self.require_admin('manager')
            if not s2: return
            db = get_db()
            updates=[]; params=[]
            if 'status' in data:
                updates += ['status=?','reviewed_by=?','reviewed_at=?']
                params  += [data['status'], s['name'], datetime.now().isoformat()]
            if 'admin_note' in data:
                updates.append('admin_note=?'); params.append(data['admin_note'])
            if updates:
                params.append(m.group(1))
                db.execute(f"UPDATE incidents SET {','.join(updates)} WHERE id=?", params)
                audit(db, s, 'INCIDENT_UPDATE', m.group(1)); db.commit()
            row = R(db.execute('''SELECT i.*,g.name as guard_name,s.name as site_name
                FROM incidents i JOIN guards g ON g.id=i.guard_id
                JOIN sites s ON s.id=i.site_id WHERE i.id=?''', (m.group(1),)).fetchone())
            db.close(); self.send_json(row); return

        m = re.match(r'^/api/admins/([^/]+)$', path)
        if m:
            s2 = self.require_admin('administrator')
            if not s2: return
            db = get_db()
            target = R(db.execute('SELECT role FROM admins WHERE id=?',(m.group(1),)).fetchone())
            # Administrator cannot modify superadmin accounts or assign superadmin role
            if s2.get('role') == 'administrator':
                if target and target.get('role') == 'superadmin':
                    db.close(); self.err('Insufficient permissions to modify superadmin', 403); return
                if data.get('role') == 'superadmin':
                    db.close(); self.err('Insufficient permissions to assign superadmin role', 403); return
            updates = []
            params  = []
            if 'role'   in data: updates.append('role=?');   params.append(data['role'])
            if 'active' in data: updates.append('active=?'); params.append(int(data['active']))
            if 'name'   in data: updates.append('name=?');   params.append(data['name'])
            if data.get('new_password'):
                h, salt = hash_password(data['new_password'])
                updates += ['password_hash=?','salt=?']; params += [h, salt]
            if updates:
                params.append(m.group(1))
                db.execute(f"UPDATE admins SET {','.join(updates)} WHERE id=?", params)
                audit(db, s, 'ADMIN_UPDATE', m.group(1)); db.commit()
            if 'site_ids' in data:
                db.execute('DELETE FROM client_sites WHERE admin_id=?', (m.group(1),))
                for site_id in (data.get('site_ids') or []):
                    db.execute('INSERT OR IGNORE INTO client_sites (admin_id,site_id) VALUES (?,?)',
                               (m.group(1), site_id))
                db.commit()
            row = R(db.execute(
                'SELECT id,name,email,role,active,last_login,created_at FROM admins WHERE id=?',
                (m.group(1),)).fetchone())
            if row and row['role'] == 'client':
                row['site_ids'] = self.client_site_ids(m.group(1))
            db.close(); self.send_json(row); return

        self.send_response(404); self.end_headers()

    def do_DELETE(self): self._dispatch('DELETE', self._route_DELETE)

    # ── DELETE ─────────────────────────────────────────────────────────────────
    def _route_DELETE(self):
        path = urlparse(self.path).path

        # Client portal: cancel a shift at their own site. A soft cancel
        # (cancelled=1), same as the admin path — never a hard delete, so the
        # record stays for audit/reporting. No separate notification here
        # either, matching the admin cancel flow exactly: this app doesn't
        # push/email a guard on cancellation today, staff or client-driven.
        m = re.match(r'^/api/client/shifts/([^/]+)$', path)
        if m:
            s3 = self.require_client()
            if s3 is None: return
            db = get_db()
            sh = R(db.execute('SELECT * FROM shifts WHERE id=?', (m.group(1),)).fetchone())
            if not sh or sh['site_id'] not in self.client_site_ids(s3['admin_id']):
                db.close(); self.err('Shift not found', 404); return
            if sh.get('clock_in_at'):
                db.close(); self.err('This shift is already underway or completed — contact the office to cancel it', 400); return
            db.execute('UPDATE shifts SET cancelled=1 WHERE id=?', (m.group(1),))
            audit(db, {'admin_id':s3['admin_id'],'name':s3['name']}, 'CLIENT_SHIFT_CANCEL', m.group(1))
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        # Admin delete — superadmin only, cannot delete self
        m = re.match(r'^/api/admins/([^/]+)$', path)
        if m:
            s = self.require_admin('superadmin')
            if s is None: return
            if m.group(1) == s.get('admin_id'):
                self.err('Cannot delete your own account', 400); return
            db = get_db()
            target = R(db.execute('SELECT id,name FROM admins WHERE id=?',(m.group(1),)).fetchone())
            if not target:
                db.close(); self.err('Admin not found', 404); return
            db.execute('DELETE FROM admins WHERE id=?', (m.group(1),))
            audit(db, s, 'ADMIN_DELETE', target.get('name',m.group(1))); db.commit(); db.close()
            self.send_json({'ok':True}); return

        m = re.match(r'^/api/feature-flags/([^/]+)$', path)
        if m:
            s = self.require_admin('superadmin')
            if s is None: return
            db = get_db()
            db.execute('DELETE FROM feature_flags WHERE key=?', (m.group(1),))
            audit(db, s, 'FEATURE_FLAG_DELETE', m.group(1)); db.commit(); db.close()
            self.send_json({'ok':True}); return

        # A guard cancelling their own self-requested leave — scoped to their
        # own record only (never trust the ID alone; a guard could otherwise
        # cancel anyone's leave just by guessing another row's id).
        m = re.match(r'^/api/guard/leave/([^/]+)$', path)
        if m:
            gsx = self.require_guard()
            if gsx is None: return
            db = get_db()
            row = R(db.execute('SELECT guard_id FROM guard_leave WHERE id=?', (m.group(1),)).fetchone())
            if not row or row['guard_id'] != gsx['guard_id']:
                db.close(); self.err('Leave record not found', 404); return
            db.execute('DELETE FROM guard_leave WHERE id=?', (m.group(1),))
            audit(db, {'admin_id':gsx['guard_id'],'name':gsx['name']}, 'GUARD_LEAVE_CANCEL', m.group(1))
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        s = self.require_admin('manager')
        if s is None: return
        m = re.match(r'^/api/rates/([^/]+)/([^/]+)$', path)
        if m:
            db = get_db()
            db.execute('DELETE FROM rates WHERE guard_id=? AND site_id=?', (m.group(1),m.group(2)))
            db.commit(); db.close(); self.send_json({'ok':True}); return
        m = re.match(r'^/api/checkpoints/([^/]+)$', path)
        if m:
            db = get_db()
            db.execute('DELETE FROM checkpoints WHERE id=?', (m.group(1),))
            audit(db, s, 'CHECKPOINT_DELETE', m.group(1)); db.commit(); db.close()
            self.send_json({'ok':True}); return

        m = re.match(r'^/api/ratings/notes/([^/]+)$', path)
        if m:
            db = get_db()
            row = R(db.execute('SELECT guard_id,category,note FROM guard_rating_notes WHERE id=?', (m.group(1),)).fetchone())
            if not row: db.close(); self.err('Note not found', 404); return
            db.execute('DELETE FROM guard_rating_notes WHERE id=?', (m.group(1),))
            audit(db, s, 'RATING_NOTE_DELETE', f"{RATING_NOTE_LABELS.get(row['category'],row['category'])}: {row['note'][:80]}")
            db.commit(); db.close()
            self.send_json({'ok':True}); return

        # Hard delete — including its signature history. Retiring a policy
        # (PUT active=0) is the everyday path that keeps the audit trail;
        # this is only for a genuine mistake (wrong file, duplicate upload).
        m = re.match(r'^/api/policies/([^/]+)$', path)
        if m:
            db = get_db()
            row = R(db.execute('SELECT title FROM policies WHERE id=?', (m.group(1),)).fetchone())
            if not row: db.close(); self.err('Policy not found', 404); return
            db.execute('DELETE FROM policy_signatures WHERE policy_id=?', (m.group(1),))
            db.execute('DELETE FROM policies WHERE id=?', (m.group(1),))
            audit(db, s, 'POLICY_DELETE', row['title']); db.commit(); db.close()
            self.send_json({'ok':True}); return

        m = re.match(r'^/api/applications/([^/]+)$', path)
        if m:
            db = get_db()
            row = R(db.execute('SELECT name FROM job_applications WHERE id=?', (m.group(1),)).fetchone())
            if not row: db.close(); self.err('Application not found', 404); return
            db.execute('DELETE FROM job_applications WHERE id=?', (m.group(1),))
            audit(db, s, 'APPLICATION_DELETE', row['name']); db.commit(); db.close()
            self.send_json({'ok':True}); return

        m = re.match(r'^/api/leave/([^/]+)$', path)
        if m:
            db = get_db()
            db.execute('DELETE FROM guard_leave WHERE id=?', (m.group(1),))
            audit(db, s, 'LEAVE_DELETE', m.group(1)); db.commit(); db.close()
            self.send_json({'ok':True}); return
        m = re.match(r'^/api/faqs/([^/]+)$', path)
        if m:
            db = get_db()
            db.execute('DELETE FROM faqs WHERE id=?', (m.group(1),))
            audit(db, s, 'FAQ_DELETE', m.group(1)); db.commit(); db.close()
            self.send_json({'ok':True}); return
        m = re.match(r'^/api/shifts/([^/]+)$', path)
        if m:
            db = get_db()
            db.execute('DELETE FROM shifts WHERE id=?', (m.group(1),))
            audit(db, s, 'SHIFT_DELETE', m.group(1)); db.commit(); db.close()
            self.send_json({'ok':True}); return
        m = re.match(r'^/api/submissions/([^/]+)$', path)
        if m:
            # Administrator and up only: submissions are the pay/invoice record,
            # so removing one is a heavier action than the approve/reject a
            # manager can do.
            s2 = self.require_admin('administrator')
            if not s2: return
            db = get_db()
            deleted = delete_submissions(db, [m.group(1)], s)
            db.commit(); db.close()
            if not deleted: self.err('Submission not found', 404); return
            self.send_json({'ok':True,'deleted':deleted}); return
        self.send_response(404); self.end_headers()

    def do_OPTIONS(self):
        # The frontend is served from this same server, so it never makes a
        # cross-origin request and never needs CORS headers — the previous
        # wildcard Access-Control-Allow-Origin was broader than the app
        # actually requires. (In practice it was already inert: none of the
        # real GET/POST/PUT/DELETE responses ever sent that header either, so
        # a genuinely cross-origin caller could pass preflight but still never
        # read a response — this just removes the unnecessary opening cleanly.)
        self.send_response(204)
        self.security_headers()
        self.end_headers()

# ─── Main ─────────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()
    restore_sessions()
    try:
        run_db_backup()
    except Exception as e:
        logger.error('backup: startup snapshot failed', extra={'extra_fields': {'event': 'backup_startup_failed', 'error': str(e)}})
    threading.Thread(target=_backup_loop, daemon=True).start()
    try:
        db = get_db(); check_missed_clockins(db); db.close()
    except Exception as e:
        logger.error('escalation: startup missed clock-in check failed', extra={'extra_fields': {'event': 'escalation_startup_failed', 'error': str(e)}})
    threading.Thread(target=_escalation_loop, daemon=True).start()
    print(f"\n{'='*55}")
    print(f"  {COMPANY_NAME}")
    print(f"  Guard Management System  v3.0")
    print(f"{'='*55}")
    print(f"\n  http://localhost:{PORT}")
    print(f"  Admin email:    {DEFAULT_ADMIN_EMAIL}")
    print(f"  Admin password: {DEFAULT_ADMIN_PASSWORD}")
    print(f"\n  Press Ctrl+C to stop\n{'='*55}\n")
    with Server(('', PORT), Handler) as srv:
        try: srv.serve_forever()
        except KeyboardInterrupt: print('\nStopped.')
