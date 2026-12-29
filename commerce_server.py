#!/usr/bin/env python3
"""
SKY NET PRO V11.6 - public commerce service.
Payment verification: Esaalat Merchant API.
SMS: SMS.to REST API.
Electronic inventory is a separate SQLite stock and NEVER reads/writes MikroTik HotSpot users.
Python 3.10+. Put behind HTTPS reverse proxy in production.
"""
from __future__ import annotations
import os, json, re, hmac, hashlib, sqlite3, secrets, threading, time, uuid, datetime as dt
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, unquote
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from cryptography.fernet import Fernet, InvalidToken

ROOT = Path(__file__).resolve().parent
try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass
DB_PATH = Path(os.environ.get("COMMERCE_DB", str(ROOT / "commerce.sqlite3")))
HOST = os.environ.get("COMMERCE_HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT") or os.environ.get("COMMERCE_PORT", "8787"))
PUBLIC_ORIGIN = os.environ.get("COMMERCE_PUBLIC_ORIGIN", "").rstrip("/")
ADMIN_TOKEN = os.environ.get("COMMERCE_ADMIN_TOKEN", "")
ESAALAT_BASE = os.environ.get("ESAALAT_BASE_URL", "https://api.esaalat.com/api/v1/merchant").rstrip("/")
ESAALAT_CLIENT_ID = os.environ.get("ESAALAT_CLIENT_ID", "")
ESAALAT_CLIENT_SECRET = os.environ.get("ESAALAT_CLIENT_SECRET", "")
ESAALAT_WEBHOOK_SECRET = os.environ.get("ESAALAT_WEBHOOK_SECRET", "")
SMS_PROVIDER = os.environ.get("SMS_PROVIDER", "sms.to").lower()
SMS_TO_API_KEY = os.environ.get("SMS_TO_API_KEY", "")
SMS_TO_SENDER_ID = os.environ.get("SMS_TO_SENDER_ID", "")
FERNET_KEY = os.environ.get("COMMERCE_FERNET_KEY", "")
LOW_STOCK_DEFAULT = int(os.environ.get("LOW_STOCK_DEFAULT", "10"))
ORDER_HOLD_SECONDS = 3600
MAX_BODY = 25_000_000

if not FERNET_KEY:
    raise SystemExit("COMMERCE_FERNET_KEY is required. Generate it with: python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\"")
try:
    CIPHER = Fernet(FERNET_KEY.encode())
except Exception as exc:
    raise SystemExit("Invalid COMMERCE_FERNET_KEY") from exc

DB_LOCK = threading.RLock()
TOKEN_LOCK = threading.Lock()
TOKEN_CACHE = {"value": None, "expires": 0}

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

def parse_iso(value):
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except Exception:
        return dt.datetime.now(dt.timezone.utc)

def db():
    conn = sqlite3.connect(DB_PATH, timeout=20, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=20000")
    return conn

def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS inventory(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      code_hash TEXT NOT NULL UNIQUE,
      code_enc BLOB NOT NULL,
      password_enc BLOB NOT NULL,
      price INTEGER NOT NULL,
      mb INTEGER NOT NULL,
      hours INTEGER NOT NULL,
      days INTEGER NOT NULL,
      profile TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'available',
      held_order_id TEXT,
      imported_at TEXT NOT NULL,
      sold_at TEXT
    );
    CREATE INDEX IF NOT EXISTS inventory_price_status ON inventory(price,status);
    CREATE TABLE IF NOT EXISTS packages(
      price INTEGER PRIMARY KEY,
      mb INTEGER NOT NULL,
      hours INTEGER NOT NULL,
      days INTEGER NOT NULL,
      profile TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS orders(
      id TEXT PRIMARY KEY,
      access_hash TEXT NOT NULL,
      phone TEXT NOT NULL,
      price INTEGER NOT NULL,
      wallet_id TEXT NOT NULL,
      wallet_name TEXT NOT NULL,
      intent_id TEXT UNIQUE,
      pay_url TEXT,
      card_id INTEGER,
      status TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      paid_at TEXT,
      payment_reference TEXT,
      sms_state TEXT NOT NULL DEFAULT 'not_queued',
      sms_message_id TEXT,
      sms_error TEXT,
      FOREIGN KEY(card_id) REFERENCES inventory(id)
    );
    CREATE INDEX IF NOT EXISTS orders_status_created ON orders(status,created_at);
    CREATE TABLE IF NOT EXISTS webhook_events(
      event_key TEXT PRIMARY KEY,
      received_at TEXT NOT NULL,
      event_type TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS settings(
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sms_jobs(
      order_id TEXT PRIMARY KEY,
      state TEXT NOT NULL DEFAULT 'queued',
      attempts INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY(order_id) REFERENCES orders(id)
    );
    """)
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass
    c.close()

def encrypt(value):
    return CIPHER.encrypt((value or "").encode("utf-8"))

def decrypt(value):
    return CIPHER.decrypt(bytes(value)).decode("utf-8")

def json_request(url, method="GET", body=None, headers=None, timeout=12):
    raw = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    h = {"Accept": "application/json"}
    if body is not None:
        h["Content-Type"] = "application/json"
    if headers:
        h.update(headers)
    req = Request(url, data=raw, headers=h, method=method)
    try:
        with urlopen(req, timeout=timeout) as resp:
            data = resp.read(1_000_001)
            if len(data) > 1_000_000:
                raise RuntimeError("Provider response too large")
            return json.loads(data.decode("utf-8")) if data else {}
    except HTTPError as e:
        detail = e.read(2000).decode("utf-8", "replace")
        raise RuntimeError(f"Provider HTTP {e.code}: {detail}") from None
    except (URLError, TimeoutError, OSError) as e:
        raise RuntimeError("تعذر الاتصال بمزود الخدمة") from None

def esaalat_token():
    if not ESAALAT_CLIENT_ID or not ESAALAT_CLIENT_SECRET:
        raise RuntimeError("بيانات Esaalat Merchant API غير مضبوطة")
    with TOKEN_LOCK:
        if TOKEN_CACHE["value"] and TOKEN_CACHE["expires"] > time.time() + 60:
            return TOKEN_CACHE["value"]
        data = json_request(ESAALAT_BASE + "/token", "POST", headers={
            "ESAALAT-CLIENT-ID": ESAALAT_CLIENT_ID,
            "ESAALAT-CLIENT-SECRET": ESAALAT_CLIENT_SECRET
        })
        token = data.get("access_token")
        if not token:
            raise RuntimeError("لم يرجع Esaalat access_token")
        TOKEN_CACHE.update(value=token, expires=time.time() + 3300)
        return token

def esaalat(method, path, body=None, extra_headers=None):
    headers = {"Authorization": "Bearer " + esaalat_token()}
    if extra_headers:
        headers.update(extra_headers)
    return json_request(ESAALAT_BASE + path, method, body, headers)

def list_wallets():
    data = esaalat("GET", "/wallets/")
    if not isinstance(data, list):
        raise RuntimeError("استجابة قائمة المحافظ غير متوقعة")
    out = []
    for w in data:
        provider = w.get("provider") or {}
        if w.get("is_test"):
            continue
        out.append({
            "id": w.get("id"),
            "name": w.get("name") or provider.get("display_name") or "محفظة",
            "provider": provider.get("display_name") or provider.get("name") or "",
            "account_number": w.get("account_number") or "",
            "logo_url": provider.get("logo_url") or "",
            "collectable": True
        })
    return [x for x in out if x["id"]]

def inventory_counts():
    c = db()
    rows = c.execute("SELECT price, COUNT(*) AS n FROM inventory WHERE status='available' GROUP BY price ORDER BY price").fetchall()
    c.close()
    counts = {int(x["price"]): int(x["n"]) for x in rows}
    return counts

def catalog():
    c = db()
    rows = c.execute("SELECT price,mb,hours,days,profile FROM packages ORDER BY price").fetchall()
    c.close()
    counts = inventory_counts()
    return [{"price": int(x["price"]), "mb": int(x["mb"]), "hours": int(x["hours"]),
             "days": int(x["days"]), "available": counts.get(int(x["price"]), 0)}
            for x in rows]

def low_stock():
    counts = inventory_counts()
    c = db()
    prices = [int(x[0]) for x in c.execute("SELECT price FROM packages").fetchall()]
    c.close()
    alerts = []
    for price in prices:
        threshold = get_threshold(price)
        count = counts.get(price, 0)
        if count <= threshold:
            alerts.append({"price": price, "available": count, "threshold": threshold})
    return alerts

def get_threshold(price):
    c = db()
    row = c.execute("SELECT value FROM settings WHERE key=?", (f"threshold:{int(price)}",)).fetchone()
    c.close()
    return int(row["value"]) if row else LOW_STOCK_DEFAULT

def set_threshold(price, threshold):
    if type(price) is not int or price <= 0 or type(threshold) is not int or not 0 <= threshold <= 100000:
        raise ValueError("حد التنبيه غير صالح")
    c = db()
    c.execute("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              (f"threshold:{price}", str(threshold)))
    c.close()

def import_inventory(payload):
    if not isinstance(payload, dict) or payload.get("format") != "skynet-electronic-stock-v1" or payload.get("inventory_type") != "electronic_only":
        raise ValueError("ملف المخزون ليس تصدير البيع الإلكتروني المعتمد من SKY NET PRO V11.6")
    cards = payload.get("cards")
    if not isinstance(cards, list) or not cards or len(cards) > 100000:
        raise ValueError("قائمة الكروت فارغة أو تتجاوز الحد")
    seen, inserted, skipped = set(), 0, 0
    c = db()
    try:
        c.execute("BEGIN IMMEDIATE")
        for card in cards:
            if not isinstance(card, dict):
                raise ValueError("سجل كرت غير صالح")
            code = str(card.get("code", "")).strip()
            password = str(card.get("password", "") or "")
            price, mb, hours, days = (card.get(k) for k in ("price", "mb", "h", "d"))
            profile = str(card.get("profile", "")).strip()
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", code) or (password and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", password)):
                raise ValueError("صيغة اسم أو كلمة مرور كرت غير مقبولة")
            if any(type(v) is not int or v <= 0 for v in (price, mb, hours, days)) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", profile):
                raise ValueError("بيانات فئة الكرت غير صالحة")
            key = hashlib.sha256(code.upper().encode()).hexdigest()
            if key in seen:
                skipped += 1
                continue
            seen.add(key)
            cur = c.execute("""INSERT OR IGNORE INTO inventory
                (code_hash,code_enc,password_enc,price,mb,hours,days,profile,status,imported_at)
                VALUES(?,?,?,?,?,?,?,?, 'available', ?)""",
                (key, encrypt(code), encrypt(password), price, mb, hours, days, profile, now()))
            if cur.rowcount:
                inserted += 1
                c.execute("""INSERT INTO packages(price,mb,hours,days,profile) VALUES(?,?,?,?,?)
                    ON CONFLICT(price) DO UPDATE SET mb=excluded.mb,hours=excluded.hours,days=excluded.days,profile=excluded.profile""",
                    (price, mb, hours, days, profile))
            else:
                skipped += 1
        c.execute("COMMIT")
    except Exception:
        c.execute("ROLLBACK")
        raise
    finally:
        c.close()
    return {"inserted": inserted, "skipped_duplicates": skipped, "total_received": len(cards), "low_stock": low_stock()}

def reserve_card(price, order_id):
    c = db()
    try:
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT * FROM inventory WHERE price=? AND status='available' ORDER BY id LIMIT 1", (price,)).fetchone()
        if not row:
            c.execute("ROLLBACK")
            return None
        c.execute("UPDATE inventory SET status='held',held_order_id=? WHERE id=? AND status='available'", (order_id, row["id"]))
        if c.total_changes < 1:
            c.execute("ROLLBACK")
            return None
        c.execute("COMMIT")
        return dict(row)
    except Exception:
        c.execute("ROLLBACK")
        raise
    finally:
        c.close()

def release_card(card_id, order_id):
    if not card_id:
        return
    c = db()
    c.execute("UPDATE inventory SET status='available',held_order_id=NULL WHERE id=? AND held_order_id=? AND status='held'",
              (card_id, order_id))
    c.close()

def create_order(phone, price, wallet_id):
    phone = normalize_phone(phone)
    if type(price) is not int or price <= 0:
        raise ValueError("فئة الكرت غير صحيحة")
    wallets = {w["id"]: w for w in list_wallets()}
    wallet = wallets.get(wallet_id)
    if not wallet:
        raise ValueError("المحفظة غير متاحة للتحصيل الآن")
    order_id = str(uuid.uuid4())
    access = secrets.token_urlsafe(32)
    held = reserve_card(price, order_id)
    if not held:
        raise ValueError("نفد مخزون البيع الإلكتروني لهذه الفئة. اختر فئة أخرى أو انتظر إعادة التزويد.")
    created = dt.datetime.now(dt.timezone.utc)
    expires = (created + dt.timedelta(seconds=ORDER_HOLD_SECONDS)).isoformat(timespec="seconds")
    c = db()
    c.execute("""INSERT INTO orders(id,access_hash,phone,price,wallet_id,wallet_name,card_id,status,created_at,expires_at)
                 VALUES(?,?,?,?,?,?,?,'creating',?,?)""",
              (order_id, hashlib.sha256(access.encode()).hexdigest(), phone, price, wallet_id, wallet["name"], held["id"], created.isoformat(timespec="seconds"), expires))
    c.close()
    try:
        intent = esaalat("POST", "/intents/", {
            "wallet": wallet_id, "amount": str(price), "currency": "YER",
            "external_order_id": order_id,
            "notes": "SKY NET PRO electronic internet card"
        }, {"ESAALAT-IDEMPOTENCY-KEY": order_id})
        intent_id = intent.get("id")
        pay_url = intent.get("pay_url") or intent.get("portal_url") or intent.get("checkout_url")
        if not intent_id or not pay_url or not str(pay_url).startswith("https://"):
            raise RuntimeError("لم يرجع Esaalat معرف طلب ورابط دفع آمن؛ راجع حساب التاجر")
        c = db()
        c.execute("UPDATE orders SET intent_id=?,pay_url=?,status='payment_pending' WHERE id=?",
                  (intent_id, pay_url, order_id))
        c.close()
    except Exception:
        release_card(held["id"], order_id)
        c = db()
        c.execute("UPDATE orders SET status='payment_setup_failed' WHERE id=?", (order_id,))
        c.close()
        raise
    return {"order_id": order_id, "access_token": access, "pay_url": pay_url,
            "amount": price, "wallet": wallet["name"], "expires_at": expires}

def normalize_phone(value):
    s = re.sub(r"[^\d+]", "", str(value or ""))
    s = s.replace(" ", "")
    if s.startswith("00"):
        s = "+" + s[2:]
    if s.startswith("0") and len(s) == 10:
        s = "+967" + s[1:]
    elif re.fullmatch(r"7\d{8}", s):
        s = "+967" + s
    elif re.fullmatch(r"9677\d{8}", s):
        s = "+" + s
    if not re.fullmatch(r"\+9677\d{8}", s):
        raise ValueError("أدخل رقم جوال يمني صحيحًا مثل 777123456")
    return s

def order_auth(order_id, token):
    c = db()
    row = c.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
    c.close()
    if not row or not token or not hmac.compare_digest(row["access_hash"], hashlib.sha256(token.encode()).hexdigest()):
        raise PermissionError("طلب غير موجود أو رمز الوصول غير صحيح")
    return dict(row)

def attach_reference(order_id, access, reference):
    order = order_auth(order_id, access)
    reference = str(reference or "").strip()
    if not reference or len(reference) > 128:
        raise ValueError("أدخل مرجع الحوالة كما يظهر في تطبيق المحفظة")
    if order["status"] != "payment_pending":
        raise ValueError("هذا الطلب لم يعد بانتظار الدفع")
    # The checkout phone is the recipient number for card delivery, not
    # necessarily the sender's wallet number. Match only the transaction
    # reference supplied by the buyer to avoid asserting a false payer phone.
    result = esaalat("PATCH", f"/intents/{order['intent_id']}/", {
        "references": [{"type": "REFERENCE", "value": reference}]
    })
    c = db()
    c.execute("UPDATE orders SET payment_reference=? WHERE id=? AND status='payment_pending'", (reference, order_id))
    c.close()
    return {"status": result.get("status", "PENDING"), "message": "تم إرسال مرجع الحوالة للتحقق الرسمي"}

def verify_webhook_signature(raw, header):
    if not ESAALAT_WEBHOOK_SECRET:
        return False
    try:
        parts = dict(p.split("=", 1) for p in header.split(","))
        ts, supplied = parts["t"], parts["v1"]
        if abs(time.time() - int(ts)) > 300:
            return False
        digest = hmac.new(ESAALAT_WEBHOOK_SECRET.encode(), ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
        return hmac.compare_digest(digest, supplied)
    except Exception:
        return False

def verify_intent_with_provider(intent_id, order):
    detail = esaalat("GET", f"/intents/{intent_id}/")
    if detail.get("status") != "VERIFIED":
        raise RuntimeError("حالة الدفع لدى المصدر ليست VERIFIED")
    if detail.get("manual_override") is True or detail.get("collected_manually") is True:
        raise RuntimeError("الدفعة سُجلت يدويًا؛ لا تسليم آلي")
    if str(detail.get("external_order_id")) != order["id"]:
        raise RuntimeError("مرجع الطلب لا يطابق طلب SKY NET")
    if str(detail.get("currency")) != "YER":
        raise RuntimeError("عملة الدفع لا تطابق العملة المطلوبة")
    amount = detail.get("payable_amount") or detail.get("base_amount")
    try:
        from decimal import Decimal, InvalidOperation
        if Decimal(str(amount)) != Decimal(int(order["price"])):
            raise RuntimeError("المبلغ المدفوع لا يطابق سعر الكرت")
    except (TypeError, ValueError, InvalidOperation):
        raise RuntimeError("تعذر تأكيد مبلغ الدفع")
    wallet = detail.get("wallet") or {}
    if wallet.get("id") != order["wallet_id"]:
        raise RuntimeError("محفظة الدفع لا تطابق المحفظة المحددة في الطلب")
    expected_reference = str(order.get("payment_reference") or "").strip()
    matched_event = detail.get("matched_event") or {}
    provider_reference = str(detail.get("reference") or matched_event.get("reference") or "").strip()
    if not expected_reference or not provider_reference or not hmac.compare_digest(expected_reference, provider_reference):
        raise RuntimeError("مرجع الحوالة لدى إيصالات لا يطابق مرجع الطلب")
    return detail

def process_verified_payment(payload):
    order_id = str(payload.get("order_id") or "")
    intent_id = str(payload.get("intent_id") or "")
    if not order_id or not intent_id:
        raise ValueError("Webhook لا يحتوي على مرجع الطلب")
    c = db()
    order_row = c.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
    c.close()
    if not order_row:
        raise ValueError("طلب غير معروف")
    order = dict(order_row)
    if order["intent_id"] != intent_id:
        raise ValueError("معرف Intent غير مطابق")
    if order["status"] in ("paid_sms_pending", "sms_submitted", "delivered"):
        return {"duplicate": True}
    detail = verify_intent_with_provider(intent_id, order)
    c = db()
    try:
        c.execute("BEGIN IMMEDIATE")
        current = c.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()
        if current["status"] in ("paid_sms_pending", "sms_submitted", "delivered"):
            c.execute("COMMIT")
            return {"duplicate": True}
        inv = c.execute("SELECT * FROM inventory WHERE id=? AND held_order_id=? AND status='held'",
                        (current["card_id"], order_id)).fetchone()
        if not inv:
            c.execute("UPDATE orders SET status='paid_no_stock' WHERE id=?", (order_id,))
            c.execute("COMMIT")
            return {"paid_no_stock": True}
        c.execute("UPDATE inventory SET status='sold',sold_at=? WHERE id=?", (now(), inv["id"]))
        c.execute("UPDATE orders SET status='paid_sms_pending',paid_at=?,sms_state='queued' WHERE id=?",
                  (now(), order_id))
        c.execute("INSERT OR IGNORE INTO sms_jobs(order_id,state,created_at,updated_at) VALUES(?,'queued',?,?)",
                  (order_id, now(), now()))
        c.execute("COMMIT")
    except Exception:
        c.execute("ROLLBACK")
        raise
    finally:
        c.close()
    return {"queued": True}

def send_sms(order_id):
    if SMS_PROVIDER != "sms.to":
        raise RuntimeError("مزود SMS غير مدعوم في هذه الحزمة؛ اختر sms.to أو أضف محولًا موثقًا")
    if not SMS_TO_API_KEY or not SMS_TO_SENDER_ID:
        raise RuntimeError("إعداد SMS.to غير مكتمل: يلزم API key وSender ID معتمد")
    c = db()
    order = c.execute("""SELECT o.*,i.code_enc,i.password_enc,i.price AS card_price
                         FROM orders o JOIN inventory i ON i.id=o.card_id WHERE o.id=?""", (order_id,)).fetchone()
    c.close()
    if not order or order["status"] not in ("paid_sms_pending", "sms_submitted", "delivered"):
        raise RuntimeError("الطلب غير مدفوع أو غير موجود")
    code = decrypt(order["code_enc"])
    pin = decrypt(order["password_enc"])
    message = f"شبكة سكاي نت\nفئة {order['price']} ريال\nرقم الكرت: {code}"
    if pin:
        message += f"\nكلمة المرور: {pin}"
    message += "\nشكرًا لشرائك."
    result = json_request("https://api.sms.to/sms/send", "POST", {
        "message": message,
        "to": order["phone"],
        "sender_id": SMS_TO_SENDER_ID
    }, {"Authorization": "Bearer " + SMS_TO_API_KEY}, timeout=15)
    message_id = str(result.get("message_id") or result.get("id") or "")
    c = db()
    c.execute("UPDATE orders SET status='sms_submitted',sms_state='accepted',sms_message_id=?,sms_error=NULL WHERE id=?",
              (message_id, order_id))
    c.execute("UPDATE sms_jobs SET state='accepted',attempts=attempts+1,updated_at=? WHERE order_id=?",
              (now(), order_id))
    c.close()
    return {"accepted": True, "message_id": message_id}

def sms_worker():
    while True:
        try:
            c = db()
            job = c.execute("SELECT order_id FROM sms_jobs WHERE state IN ('queued','retry') ORDER BY created_at LIMIT 1").fetchone()
            c.close()
            if not job:
                time.sleep(3)
                continue
            order_id = job["order_id"]
            c = db()
            c.execute("UPDATE sms_jobs SET state='sending',attempts=attempts+1,updated_at=? WHERE order_id=? AND state IN ('queued','retry')",
                      (now(), order_id))
            c.close()
            try:
                send_sms(order_id)
            except Exception as exc:
                c = db()
                c.execute("UPDATE sms_jobs SET state='failed',updated_at=? WHERE order_id=?", (now(), order_id))
                c.execute("UPDATE orders SET sms_state='failed',sms_error=?,status='paid_sms_pending' WHERE id=?",
                          (str(exc)[:300], order_id))
                c.close()
        except Exception:
            time.sleep(5)

def expire_worker():
    while True:
        try:
            c = db()
            rows = c.execute("SELECT id,card_id FROM orders WHERE status='payment_pending' AND expires_at<=?",
                             (now(),)).fetchall()
            for row in rows:
                c.execute("BEGIN IMMEDIATE")
                cur = c.execute("UPDATE orders SET status='expired' WHERE id=? AND status='payment_pending'", (row["id"],))
                if cur.rowcount:
                    c.execute("UPDATE inventory SET status='available',held_order_id=NULL WHERE id=? AND held_order_id=? AND status='held'",
                              (row["card_id"], row["id"]))
                c.execute("COMMIT")
            c.close()
        except Exception:
            try: c.close()
            except Exception: pass
        time.sleep(20)

def admin_ok(handler):
    if not ADMIN_TOKEN:
        return False
    auth = handler.headers.get("Authorization", "")
    return auth.startswith("Bearer ") and hmac.compare_digest(auth[7:], ADMIN_TOKEN)

def send_json(handler, status, obj):
    raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("Referrer-Policy", "no-referrer")
    handler.end_headers()
    handler.wfile.write(raw)

def read_json(handler):
    n = int(handler.headers.get("Content-Length", "0"))
    if n <= 0 or n > MAX_BODY:
        raise ValueError("حجم الطلب غير صالح")
    return json.loads(handler.rfile.read(n).decode("utf-8"))

class Handler(BaseHTTPRequestHandler):
    server_version = "SKYNET-COMMERCE/1.0"
    def log_message(self, *args): pass
    def do_OPTIONS(self):
        self.send_response(204)
        origin = self.headers.get("Origin", "").rstrip("/")
        if PUBLIC_ORIGIN and origin == PUBLIC_ORIGIN:
            self.send_header("Access-Control-Allow-Origin", PUBLIC_ORIGIN)
            self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()
    def do_GET(self):
        path = urlparse(self.path).path
        try:
            if path in ("/", "/checkout"):
                return self.static("checkout.html")
            if path == "/admin":
                return self.static("admin.html")
            if path == "/api/health":
                return send_json(self, 200, {"ok": True, "service": "SKY NET PRO commerce", "payments_configured": bool(ESAALAT_CLIENT_ID and ESAALAT_CLIENT_SECRET), "sms_configured": bool(SMS_TO_API_KEY and SMS_TO_SENDER_ID), "webhook_configured": bool(ESAALAT_WEBHOOK_SECRET)})
            if path == "/api/public/catalog":
                return send_json(self, 200, {"ok": True, "packages": catalog(), "low_stock": low_stock()})
            if path == "/api/public/wallets":
                return send_json(self, 200, {"ok": True, "wallets": list_wallets()})
            if path.startswith("/api/orders/"):
                order_id = path.rsplit("/", 1)[-1]
                token = self.headers.get("Authorization", "").removeprefix("Bearer ")
                order = order_auth(order_id, token)
                return send_json(self, 200, {"ok": True, "status": order["status"], "sms_state": order["sms_state"], "price": order["price"], "expires_at": order["expires_at"], "sms_error": order["sms_error"]})
            if path == "/api/admin/diagnostics":
                if not admin_ok(self): return send_json(self, 401, {"ok": False, "error": "رمز الإدارة غير صحيح"})
                diag = {
                    "payments_configured": bool(ESAALAT_CLIENT_ID and ESAALAT_CLIENT_SECRET),
                    "webhook_configured": bool(ESAALAT_WEBHOOK_SECRET),
                    "sms_configured": bool(SMS_TO_API_KEY and SMS_TO_SENDER_ID),
                    "esaalat_api": "not_configured",
                    "wallet_count": 0,
                    "wallets": []
                }
                if diag["payments_configured"]:
                    try:
                        wallets = list_wallets()
                        diag["esaalat_api"] = "connected"
                        diag["wallet_count"] = len(wallets)
                        diag["wallets"] = [{
                            "name": w.get("name", ""),
                            "provider": w.get("provider", ""),
                            "account_masked": ("••••" + str(w.get("account_number", ""))[-4:]) if w.get("account_number") else ""
                        } for w in wallets]
                    except Exception:
                        diag["esaalat_api"] = "error"
                        diag["wallet_error"] = "تعذر مصادقة إيصالات أو جلب المحافظ؛ راجع مفاتيح API وحالة مراقبة المحفظة."
                return send_json(self, 200, {"ok": True, "diagnostics": diag})
            if path == "/api/admin/stock":
                if not admin_ok(self): return send_json(self, 401, {"ok": False, "error": "رمز الإدارة غير صحيح"})
                c = db()
                rows = c.execute("SELECT price,status,COUNT(*) n FROM inventory GROUP BY price,status ORDER BY price,status").fetchall()
                orders = c.execute("SELECT id,phone,price,wallet_name,status,created_at,sms_state,sms_error FROM orders ORDER BY created_at DESC LIMIT 100").fetchall()
                c.close()
                return send_json(self, 200, {"ok": True, "stock": [dict(x) for x in rows], "low_stock": low_stock(), "orders": [dict(x) for x in orders]})
            return send_json(self, 404, {"ok": False, "error": "المسار غير موجود"})
        except PermissionError as e:
            return send_json(self, 403, {"ok": False, "error": str(e)})
        except Exception as e:
            return send_json(self, 502, {"ok": False, "error": str(e)[:300]})
    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path == "/webhooks/esaalat":
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 1_000_000:
                    return send_json(self, 413, {"ok": False, "error": "حجم Webhook غير صالح"})
                raw = self.rfile.read(length)
                if not verify_webhook_signature(raw, self.headers.get("X-Esaalat-Signature", "")):
                    return send_json(self, 401, {"ok": False, "error": "توقيع Webhook غير صحيح"})
                payload = json.loads(raw.decode("utf-8"))
                if payload.get("event") == "payment.received" and payload.get("is_test") is True:
                    event_key = str(payload.get("event_id") or "")
                    if not event_key:
                        return send_json(self, 400, {"ok": False, "error": "حدث الاختبار لا يحتوي event_id"})
                    c = db()
                    c.execute("INSERT OR IGNORE INTO webhook_events(event_key,received_at,event_type) VALUES(?,?,?)",
                              (event_key, now(), "payment.received"))
                    c.close()
                    return send_json(self, 200, {"ok": True, "test_event_received": True, "no_order_released": True})
                if payload.get("event") != "payment.verified":
                    return send_json(self, 200, {"ok": True, "ignored": True})
                event_key = str(payload.get("intent_id") or payload.get("payment_id") or "")
                c = db()
                seen = c.execute("SELECT event_key FROM webhook_events WHERE event_key=?", (event_key,)).fetchone()
                if seen:
                    c.close()
                    return send_json(self, 200, {"ok": True, "duplicate": True})
                c.execute("INSERT INTO webhook_events(event_key,received_at,event_type) VALUES(?,?,?)",
                          (event_key, now(), payload.get("event", "")))
                c.close()
                try:
                    result = process_verified_payment(payload)
                except Exception:
                    # Do not acknowledge unverified payment. Esaalat retries the webhook.
                    c = db()
                    c.execute("DELETE FROM webhook_events WHERE event_key=?", (event_key,))
                    c.close()
                    raise
                return send_json(self, 200, {"ok": True, **result})
            if path == "/api/orders":
                b = read_json(self)
                result = create_order(b.get("phone"), b.get("price"), b.get("wallet_id"))
                return send_json(self, 201, {"ok": True, **result})
            if path.startswith("/api/orders/") and path.endswith("/reference"):
                parts = path.strip("/").split("/")
                if len(parts) != 4:
                    return send_json(self, 404, {"ok": False, "error": "المسار غير موجود"})
                b = read_json(self)
                access = self.headers.get("Authorization", "").removeprefix("Bearer ")
                result = attach_reference(parts[2], access, b.get("reference"))
                return send_json(self, 200, {"ok": True, **result})
            if path == "/api/admin/inventory/import":
                if not admin_ok(self): return send_json(self, 401, {"ok": False, "error": "رمز الإدارة غير صحيح"})
                return send_json(self, 200, {"ok": True, **import_inventory(read_json(self))})
            if path == "/api/admin/threshold":
                if not admin_ok(self): return send_json(self, 401, {"ok": False, "error": "رمز الإدارة غير صحيح"})
                b = read_json(self)
                set_threshold(b.get("price"), b.get("threshold"))
                return send_json(self, 200, {"ok": True, "low_stock": low_stock()})
            if path.startswith("/api/admin/retry-sms/"):
                if not admin_ok(self): return send_json(self, 401, {"ok": False, "error": "رمز الإدارة غير صحيح"})
                order_id = path.rsplit("/", 1)[-1]
                c = db()
                row = c.execute("SELECT status FROM orders WHERE id=?", (order_id,)).fetchone()
                if not row or row["status"] not in ("paid_sms_pending", "sms_submitted"):
                    c.close()
                    return send_json(self, 409, {"ok": False, "error": "لا يمكن إعادة إرسال SMS لهذا الطلب"})
                c.execute("INSERT INTO sms_jobs(order_id,state,attempts,created_at,updated_at) VALUES(?,'retry',0,?,?) ON CONFLICT(order_id) DO UPDATE SET state='retry',updated_at=excluded.updated_at",
                          (order_id, now(), now()))
                c.execute("UPDATE orders SET sms_state='retry_requested',sms_error=NULL WHERE id=?", (order_id,))
                c.close()
                return send_json(self, 202, {"ok": True, "message": "تم وضع الرسالة في قائمة إعادة المحاولة"})
            return send_json(self, 404, {"ok": False, "error": "المسار غير موجود"})
        except PermissionError as e:
            return send_json(self, 403, {"ok": False, "error": str(e)})
        except ValueError as e:
            return send_json(self, 400, {"ok": False, "error": str(e)[:300]})
        except Exception as e:
            return send_json(self, 502, {"ok": False, "error": str(e)[:300]})
    def static(self, name):
        p = (ROOT / name).resolve()
        if p.parent != ROOT.resolve() or not p.is_file():
            return send_json(self, 404, {"ok": False, "error": "الصفحة غير موجودة"})
        raw = p.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(raw)

def main():
    if not ADMIN_TOKEN:
        raise SystemExit("COMMERCE_ADMIN_TOKEN must be configured")
    init_db()
    threading.Thread(target=sms_worker, daemon=True).start()
    threading.Thread(target=expire_worker, daemon=True).start()
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"SKY NET PRO commerce listening on {HOST}:{PORT}", flush=True)
    print("Use HTTPS reverse proxy; never expose this HTTP port directly to the Internet.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

if __name__ == "__main__":
    main()
