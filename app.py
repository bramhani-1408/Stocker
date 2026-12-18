"""
Stocker - Cloud Stock Trading Web Application
Single-file Flask backend integrated with Amazon DynamoDB, Amazon SNS, and AWS IAM.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import secrets
import uuid
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from functools import wraps
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key
from boto3.dynamodb.types import TypeSerializer
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

# Load .env if present (safe no-op when systemd EnvironmentFile injects variables)
load_dotenv()

# ---------------------------------------------------------------------------
# Logging Configuration (never log passwords, keys, tokens, or raw PII)
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("stocker")

# ---------------------------------------------------------------------------
# Flask Application & Security Configuration
# ---------------------------------------------------------------------------
app = Flask(__name__)

_env_name = os.environ.get("FLASK_ENV", "production").strip().lower()
_raw_secret = os.environ.get("FLASK_SECRET_KEY", "").strip()
_placeholder_secrets = {
    "",
    "replace-with-a-64-char-random-hex-string",
    "change-me",
    "dev-secret",
}

if _raw_secret in _placeholder_secrets:
    if _env_name == "development":
        _raw_secret = secrets.token_hex(32)
        logger.warning(
            "FLASK_SECRET_KEY not configured; generated ephemeral development key."
        )
    else:
        # Generate a process-local fallback so CLI commands (flask seed-stocks) can still load,
        # while warning operators loudly to set FLASK_SECRET_KEY in .env before serving traffic.
        _raw_secret = secrets.token_hex(32)
        logger.error(
            "FLASK_SECRET_KEY is missing or uses a placeholder! Set a strong random key in .env."
        )

app.secret_key = _raw_secret
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SESSION_COOKIE_SECURE", "false").strip().lower() == "true"
)
app.config["PERMANENT_SESSION_LIFETIME"] = 3600 * 8  # 8 hours

if os.environ.get("TRUST_PROXY_HEADERS", "true").strip().lower() == "true":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

# ---------------------------------------------------------------------------
# AWS & Application Settings
# ---------------------------------------------------------------------------
AWS_REGION = os.environ.get("AWS_REGION", "us-east-1").strip() or "us-east-1"
USERS_TABLE_NAME = os.environ.get("DYNAMODB_USERS_TABLE", "StockerUsers").strip()
STOCKS_TABLE_NAME = os.environ.get("DYNAMODB_STOCKS_TABLE", "StockerStocks").strip()
HOLDINGS_TABLE_NAME = os.environ.get(
    "DYNAMODB_HOLDINGS_TABLE", "StockerHoldings"
).strip()
TRANSACTIONS_TABLE_NAME = os.environ.get(
    "DYNAMODB_TRANSACTIONS_TABLE", "StockerTransactions"
).strip()
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "").strip()

try:
    DEFAULT_STARTING_CASH = Decimal(
        os.environ.get("DEFAULT_STARTING_CASH", "10000.00")
    ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    if DEFAULT_STARTING_CASH < Decimal("0.00"):
        DEFAULT_STARTING_CASH = Decimal("10000.00")
except InvalidOperation:
    DEFAULT_STARTING_CASH = Decimal("10000.00")

BOTO_CONFIG = Config(
    region_name=AWS_REGION,
    connect_timeout=5,
    read_timeout=10,
    retries={"max_attempts": 2, "mode": "standard"},
)

_type_serializer = TypeSerializer()

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
SYMBOL_REGEX = re.compile(r"^[A-Z0-9.\-]{1,10}$")

DEFAULT_SEED_STOCKS = [
    ("AAPL", "Apple Inc.", "Technology", "228.50", "1.15"),
    ("AMZN", "Amazon.com, Inc.", "Consumer Discretionary", "212.40", "0.85"),
    ("MSFT", "Microsoft Corporation", "Technology", "438.20", "0.64"),
    ("GOOGL", "Alphabet Inc.", "Communication Services", "191.30", "-0.42"),
    ("NVDA", "NVIDIA Corporation", "Semiconductors", "138.75", "2.35"),
    ("TSLA", "Tesla, Inc.", "Automotive", "342.10", "-1.10"),
    ("META", "Meta Platforms, Inc.", "Communication Services", "612.80", "1.48"),
    ("NFLX", "Netflix, Inc.", "Entertainment", "905.25", "0.52"),
    ("ORCL", "Oracle Corporation", "Cloud & Software", "178.60", "0.95"),
    ("IBM", "International Business Machines", "Enterprise Tech", "221.40", "-0.25"),
]


# ---------------------------------------------------------------------------
# AWS SDK Clients (uses EC2 IAM Instance Profile or standard AWS cred chain)
# ---------------------------------------------------------------------------
def get_dynamodb_resource():
    """Return a boto3 DynamoDB resource configured for AWS_REGION."""
    return boto3.resource("dynamodb", region_name=AWS_REGION, config=BOTO_CONFIG)


def get_dynamodb_client():
    """Return a low-level boto3 DynamoDB client for atomic transactions."""
    return boto3.client("dynamodb", region_name=AWS_REGION, config=BOTO_CONFIG)


def get_sns_client():
    """Return a boto3 SNS client configured for AWS_REGION."""
    return boto3.client("sns", region_name=AWS_REGION, config=BOTO_CONFIG)


def serialize_av(data: dict[str, Any]) -> dict[str, Any]:
    """Convert a Python dict (with str/Decimal/bool/int) to DynamoDB AttributeValue map."""
    return {k: _type_serializer.serialize(v) for k, v in data.items()}


# ---------------------------------------------------------------------------
# Utility & Formatting Helpers
# ---------------------------------------------------------------------------
def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with millisecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def to_decimal(value: Any, places: str = "0.01") -> Decimal:
    """Safely convert numeric values to quantized Decimal."""
    if isinstance(value, Decimal):
        dec = value
    else:
        dec = Decimal(str(value).strip())
    return dec.quantize(Decimal(places), rounding=ROUND_HALF_UP)


def mask_email(email: str) -> str:
    """Mask an email address for safe logging and shared SNS fan-out messages."""
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    elif len(local) == 2:
        masked_local = local[0] + "*"
    else:
        masked_local = local[0] + ("*" * min(len(local) - 2, 5)) + local[-1]
    return f"{masked_local}@{domain}"


def encode_page_token(last_key: dict[str, Any] | None) -> str | None:
    """Encode DynamoDB LastEvaluatedKey as a URL-safe base64 string."""
    if not last_key:
        return None
    raw = json.dumps(last_key, default=str).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_page_token(token: str | None) -> dict[str, Any] | None:
    """Decode a URL-safe base64 pagination token into an ExclusiveStartKey dict."""
    if not token:
        return None
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        parsed = json.loads(raw.decode("utf-8"))
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        return None
    return None


def describe_aws_error(exc: Exception) -> str:
    """Return a clean, beginner-friendly error message without leaking credentials."""
    if isinstance(exc, NoCredentialsError):
        return (
            "AWS credentials were not found. On EC2, attach the Stocker IAM Instance "
            "Profile role to the instance."
        )
    if isinstance(exc, ClientError):
        err = exc.response.get("Error", {})
        code = err.get("Code", "UnknownError")
        msg = err.get("Message", "An AWS service error occurred.")
        if code in {"AccessDeniedException", "UnauthorizedOperation", "AuthorizationError"}:
            return f"AWS IAM permission denied ({code}). Verify the EC2 IAM role policy."
        if code == "ResourceNotFoundException":
            return (
                f"Required AWS resource not found ({code}). Verify DynamoDB table names "
                f"and AWS_REGION={AWS_REGION}."
            )
        return f"AWS error ({code}): {msg}"
    if isinstance(exc, BotoCoreError):
        return f"AWS connection error: {exc}"
    return "An unexpected server error occurred."


# ---------------------------------------------------------------------------
# CSRF Protection & Auth Decorators
# ---------------------------------------------------------------------------
def get_csrf_token() -> str:
    """Return or initialize the per-session CSRF token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


@app.context_processor
def inject_template_globals():
    """Expose CSRF token, current user summary, and formatting helpers to templates."""
    return {
        "csrf_token": get_csrf_token,
        "current_user_email": session.get("user_email"),
        "current_user_name": session.get("user_name"),
        "current_user_role": session.get("user_role"),
        "aws_region": AWS_REGION,
    }


@app.before_request
def validate_csrf_on_write():
    """Enforce CSRF token validation on all state-changing HTTP requests."""
    if app.config.get("CSRF_DISABLED_FOR_TESTS", False):
        return
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        expected = session.get("_csrf_token")
        submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not expected or not submitted or not secrets.compare_digest(expected, submitted):
            logger.warning("CSRF validation failed on %s %s", request.method, request.path)
            abort(403, description="Invalid or missing CSRF token. Refresh the page and retry.")


def login_required(view_func):
    """Require an authenticated user session."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("user_email"):
            flash("Please log in to access your Stocker account.", "warning")
            return redirect(url_for("login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped


def admin_required(view_func):
    """Require an authenticated user with role='admin'."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("user_email"):
            flash("Please log in as an administrator.", "warning")
            return redirect(url_for("login", next=request.path))
        if session.get("user_role") != "admin":
            flash("Administrator privileges are required for this page.", "error")
            return redirect(url_for("dashboard"))
        return view_func(*args, **kwargs)

    return wrapped


# ---------------------------------------------------------------------------
# Amazon SNS Notification Helpers
# ---------------------------------------------------------------------------
def is_sns_configured() -> bool:
    """Return True when SNS_TOPIC_ARN looks like a real ARN and not a placeholder."""
    return (
        bool(SNS_TOPIC_ARN)
        and SNS_TOPIC_ARN.startswith("arn:aws:sns:")
        and "YOUR_ACCOUNT_ID" not in SNS_TOPIC_ARN
    )


def publish_sns_alert(
    event_type: str,
    user_id: str,
    subject: str,
    body_lines: list[str],
) -> tuple[bool, str | None, str | None]:
    """
    Publish a non-sensitive notification event to the configured Amazon SNS topic.
    Returns (accepted_by_sns, message_id, error_message).
    Note: SNS acceptance means AWS queued the publish; actual inbox delivery depends
    on confirmed email subscriptions.
    """
    if not is_sns_configured():
        return (
            False,
            None,
            "SNS_TOPIC_ARN is not configured; notification skipped.",
        )

    message_body = "\n".join(
        body_lines
        + [
            "",
            f"Timestamp (UTC): {utc_now_iso()}",
            "Platform: Stocker on AWS EC2",
            "Note: Do not reply to this automated alert.",
        ]
    )

    try:
        sns = get_sns_client()
        response = sns.publish(
            TopicArn=SNS_TOPIC_ARN,
            Subject=subject[:100],
            Message=message_body,
            MessageAttributes={
                "event_type": {"DataType": "String", "StringValue": event_type},
                "user_id": {"DataType": "String", "StringValue": user_id},
            },
        )
        message_id = response.get("MessageId")
        logger.info(
            "SNS publish accepted event=%s user_id=%s message_id=%s",
            event_type,
            user_id,
            message_id,
        )
        return True, message_id, None
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        err_msg = describe_aws_error(exc)
        logger.warning(
            "SNS publish failed event=%s user_id=%s error=%s",
            event_type,
            user_id,
            err_msg,
        )
        return False, None, err_msg


def subscribe_email_to_sns(user_email: str, user_id: str) -> tuple[bool, str]:
    """
    Create an Amazon SNS email subscription filtered to the user's user_id attribute.
    Subscriber must click 'Confirm subscription' in the AWS email to receive alerts.
    """
    if not is_sns_configured():
        return False, "SNS_TOPIC_ARN is not configured on this server."

    try:
        sns = get_sns_client()
        filter_policy = {"user_id": [user_id]}
        resp = sns.subscribe(
            TopicArn=SNS_TOPIC_ARN,
            Protocol="email",
            Endpoint=user_email,
            Attributes={"FilterPolicy": json.dumps(filter_policy)},
            ReturnSubscriptionArn=True,
        )
        sub_arn = resp.get("SubscriptionArn", "pending confirmation")
        logger.info("SNS subscribe requested for user_id=%s status=%s", user_id, sub_arn)
        return (
            True,
            "Subscription request sent to Amazon SNS. Check your email inbox (and spam folder) "
            "and click 'Confirm subscription' before trade alerts can be delivered.",
        )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        return False, describe_aws_error(exc)


# ---------------------------------------------------------------------------
# DynamoDB Data Access Helpers
# ---------------------------------------------------------------------------
def fetch_user(email: str) -> dict[str, Any] | None:
    """Fetch a user record by primary key email."""
    ddb = get_dynamodb_resource()
    table = ddb.Table(USERS_TABLE_NAME)
    resp = table.get_item(Key={"email": email.strip().lower()}, ConsistentRead=True)
    return resp.get("Item")


def fetch_stock(symbol: str) -> dict[str, Any] | None:
    """Fetch a stock record by uppercase ticker symbol."""
    ddb = get_dynamodb_resource()
    table = ddb.Table(STOCKS_TABLE_NAME)
    resp = table.get_item(Key={"symbol": symbol.strip().upper()}, ConsistentRead=True)
    return resp.get("Item")


def fetch_all_stocks(active_only: bool = True) -> list[dict[str, Any]]:
    """Scan all stocks with full LastEvaluatedKey pagination."""
    ddb = get_dynamodb_resource()
    table = ddb.Table(STOCKS_TABLE_NAME)
    items: list[dict[str, Any]] = []
    scan_kwargs: dict[str, Any] = {}
    while True:
        resp = table.scan(**scan_kwargs)
        items.extend(resp.get("Items", []))
        last_key = resp.get("LastEvaluatedKey")
        if not last_key:
            break
        scan_kwargs["ExclusiveStartKey"] = last_key

    if active_only:
        items = [item for item in items if item.get("is_active", True)]
    items.sort(key=lambda x: x.get("symbol", ""))
    return items


def fetch_user_holdings(user_email: str) -> list[dict[str, Any]]:
    """Query all holdings owned by user_email with full pagination."""
    ddb = get_dynamodb_resource()
    table = ddb.Table(HOLDINGS_TABLE_NAME)
    holdings: list[dict[str, Any]] = []
    query_kwargs: dict[str, Any] = {
        "KeyConditionExpression": Key("user_email").eq(user_email),
        "ConsistentRead": True,
    }
    while True:
        resp = table.query(**query_kwargs)
        holdings.extend(resp.get("Items", []))
        last_key = resp.get("LastEvaluatedKey")
        if not last_key:
            break
        query_kwargs["ExclusiveStartKey"] = last_key

    holdings = [h for h in holdings if int(h.get("shares", 0)) > 0]
    holdings.sort(key=lambda x: x.get("symbol", ""))
    return holdings


def fetch_user_holding(user_email: str, symbol: str) -> dict[str, Any] | None:
    """Fetch a single holding record for (user_email, symbol)."""
    ddb = get_dynamodb_resource()
    table = ddb.Table(HOLDINGS_TABLE_NAME)
    resp = table.get_item(
        Key={"user_email": user_email, "symbol": symbol.upper()},
        ConsistentRead=True,
    )
    return resp.get("Item")


def fetch_user_transactions(
    user_email: str, limit: int = 10, start_key: dict[str, Any] | None = None
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Query user transactions in reverse chronological order with pagination."""
    ddb = get_dynamodb_resource()
    table = ddb.Table(TRANSACTIONS_TABLE_NAME)
    query_kwargs: dict[str, Any] = {
        "KeyConditionExpression": Key("user_email").eq(user_email),
        "ScanIndexForward": False,
        "Limit": limit,
        "ConsistentRead": True,
    }
    if start_key:
        query_kwargs["ExclusiveStartKey"] = start_key

    resp = table.query(**query_kwargs)
    return resp.get("Items", []), resp.get("LastEvaluatedKey")


def update_transaction_sns_id(user_email: str, tx_key: str, sns_message_id: str) -> None:
    """Best-effort update of sns_message_id after SNS publish succeeds."""
    try:
        ddb = get_dynamodb_resource()
        table = ddb.Table(TRANSACTIONS_TABLE_NAME)
        table.update_item(
            Key={"user_email": user_email, "tx_key": tx_key},
            UpdateExpression="SET sns_message_id = :mid",
            ExpressionAttributeValues={":mid": sns_message_id},
        )
    except Exception as exc:
        logger.warning("Could not record sns_message_id on tx=%s: %s", tx_key, exc)


# ---------------------------------------------------------------------------
# Public & Authentication Routes
# ---------------------------------------------------------------------------
@app.route("/health")
def health():
    """Lightweight health check endpoint for EC2/Nginx/load-balancer monitoring."""
    return jsonify({"status": "ok", "service": "stocker", "region": AWS_REGION}), 200


@app.route("/")
def index():
    """Landing page explaining Stocker and guiding users to register or log in."""
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    """Register a new trader account in DynamoDB and send an SNS creation alert."""
    if session.get("user_email"):
        return redirect(url_for("dashboard"))

    form_data = {"full_name": "", "email": ""}
    if request.method == "POST":
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        form_data = {"full_name": full_name, "email": email}

        if len(full_name) < 2 or len(full_name) > 80:
            flash("Full name must be between 2 and 80 characters.", "error")
            return render_template("register.html", form_data=form_data), 400
        if not EMAIL_REGEX.match(email) or len(email) > 254:
            flash("Please enter a valid email address.", "error")
            return render_template("register.html", form_data=form_data), 400
        if len(password) < 8 or len(password) > 128:
            flash("Password must be between 8 and 128 characters.", "error")
            return render_template("register.html", form_data=form_data), 400
        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return render_template("register.html", form_data=form_data), 400

        user_id = str(uuid.uuid4())
        now_iso = utc_now_iso()
        new_user = {
            "email": email,
            "user_id": user_id,
            "full_name": full_name,
            "password_hash": generate_password_hash(password),
            "role": "trader",
            "cash_balance": DEFAULT_STARTING_CASH,
            "created_at": now_iso,
        }

        try:
            ddb = get_dynamodb_resource()
            table = ddb.Table(USERS_TABLE_NAME)
            table.put_item(
                Item=new_user,
                ConditionExpression="attribute_not_exists(email)",
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                flash("An account with this email already exists. Please log in.", "error")
                return render_template("register.html", form_data=form_data), 409
            flash(describe_aws_error(exc), "error")
            return render_template("register.html", form_data=form_data), 500
        except (BotoCoreError, NoCredentialsError) as exc:
            flash(describe_aws_error(exc), "error")
            return render_template("register.html", form_data=form_data), 500

        # Publish non-sensitive account creation event to SNS
        sns_ok, msg_id, sns_err = publish_sns_alert(
            event_type="ACCOUNT_CREATED",
            user_id=user_id,
            subject="Stocker Alert: New Trader Account Created",
            body_lines=[
                "Event: New Trader Account Registered",
                f"Account ID: {user_id}",
                f"Trader: {mask_email(email)}",
                f"Starting Virtual Cash: ${DEFAULT_STARTING_CASH:,.2f}",
            ],
        )

        # Log the new user in securely
        session.clear()
        session["_csrf_token"] = secrets.token_urlsafe(32)
        session.permanent = True
        session["user_email"] = email
        session["user_id"] = user_id
        session["user_name"] = full_name
        session["user_role"] = "trader"

        if sns_ok:
            flash(
                f"Account created with ${DEFAULT_STARTING_CASH:,.2f} virtual cash! "
                f"Account alert accepted by Amazon SNS (MessageId: {msg_id}). "
                "Inbox delivery requires a confirmed SNS email subscription.",
                "success",
            )
        else:
            flash(
                f"Account created with ${DEFAULT_STARTING_CASH:,.2f} virtual cash! "
                f"(SNS notification note: {sns_err})",
                "warning",
            )
        return redirect(url_for("dashboard"))

    return render_template("register.html", form_data=form_data)


@app.route("/login", methods=["GET", "POST"])
def login():
    """Authenticate an existing trader or admin against DynamoDB."""
    if session.get("user_email"):
        return redirect(
            url_for("admin_panel" if session.get("user_role") == "admin" else "dashboard")
        )

    email_value = ""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        email_value = email

        if not email or not password:
            flash("Email and password are required.", "error")
            return render_template("login.html", email_value=email_value), 400

        try:
            user = fetch_user(email)
        except (ClientError, BotoCoreError, NoCredentialsError) as exc:
            flash(describe_aws_error(exc), "error")
            return render_template("login.html", email_value=email_value), 500

        if not user or not check_password_hash(user.get("password_hash", ""), password):
            flash("Invalid email or password.", "error")
            return render_template("login.html", email_value=email_value), 401

        session.clear()
        session["_csrf_token"] = secrets.token_urlsafe(32)
        session.permanent = True
        session["user_email"] = user["email"]
        session["user_id"] = user["user_id"]
        session["user_name"] = user["full_name"]
        session["user_role"] = user.get("role", "trader")

        flash(f"Welcome back, {user['full_name']}!", "success")
        next_path = request.form.get("next") or request.args.get("next")
        if next_path and next_path.startswith("/") and not next_path.startswith("//"):
            return redirect(next_path)
        if session["user_role"] == "admin":
            return redirect(url_for("admin_panel"))
        return redirect(url_for("dashboard"))

    return render_template("login.html", email_value=email_value)


@app.route("/logout", methods=["POST"])
def logout():
    """Clear the authenticated session."""
    session.clear()
    flash("You have been logged out securely.", "success")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Trader Portfolio, Market, Trading & History Routes
# ---------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    """Render the trader portfolio overview, holdings valuation, and recent activity."""
    user_email = session["user_email"]
    try:
        user = fetch_user(user_email)
        if not user:
            session.clear()
            flash("Account record was not found. Please log in again.", "error")
            return redirect(url_for("login"))

        holdings = fetch_user_holdings(user_email)
        stocks = fetch_all_stocks(active_only=False)
        recent_txs, _ = fetch_user_transactions(user_email, limit=5)
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        flash(describe_aws_error(exc), "error")
        return render_template(
            "dashboard.html",
            user={"full_name": session.get("user_name"), "cash_balance": Decimal("0.00")},
            portfolio_rows=[],
            cash_balance=Decimal("0.00"),
            holdings_value=Decimal("0.00"),
            total_portfolio_value=Decimal("0.00"),
            total_unrealized_pnl=Decimal("0.00"),
            recent_txs=[],
            sns_configured=is_sns_configured(),
        )

    stock_map = {s["symbol"]: s for s in stocks}
    cash_balance = to_decimal(user.get("cash_balance", "0.00"))
    holdings_value = Decimal("0.00")
    total_cost_basis = Decimal("0.00")
    portfolio_rows: list[dict[str, Any]] = []

    for h in holdings:
        symbol = h["symbol"]
        shares = int(h.get("shares", 0))
        avg_cost = to_decimal(h.get("avg_cost", "0.00"))
        stock_info = stock_map.get(symbol, {})
        current_price = to_decimal(stock_info.get("current_price", avg_cost))
        market_val = (current_price * Decimal(shares)).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
        cost_basis = (avg_cost * Decimal(shares)).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
        pnl = market_val - cost_basis
        pnl_pct = (
            ((pnl / cost_basis) * Decimal("100")).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
            if cost_basis > Decimal("0.00")
            else Decimal("0.00")
        )
        holdings_value += market_val
        total_cost_basis += cost_basis
        portfolio_rows.append(
            {
                "symbol": symbol,
                "company_name": stock_info.get("company_name", symbol),
                "shares": shares,
                "avg_cost": avg_cost,
                "current_price": current_price,
                "market_value": market_val,
                "pnl": pnl,
                "pnl_pct": pnl_pct,
                "is_active": stock_info.get("is_active", True),
            }
        )

    total_portfolio_value = cash_balance + holdings_value
    total_unrealized_pnl = holdings_value - total_cost_basis

    return render_template(
        "dashboard.html",
        user=user,
        portfolio_rows=portfolio_rows,
        cash_balance=cash_balance,
        holdings_value=holdings_value,
        total_portfolio_value=total_portfolio_value,
        total_unrealized_pnl=total_unrealized_pnl,
        recent_txs=recent_txs,
        sns_configured=is_sns_configured(),
    )


@app.route("/market")
@login_required
def market():
    """Browse and filter available stocks from DynamoDB."""
    query = request.args.get("q", "").strip().lower()
    sector_filter = request.args.get("sector", "").strip()

    try:
        all_stocks = fetch_all_stocks(active_only=True)
        user = fetch_user(session["user_email"])
        cash_balance = to_decimal(user.get("cash_balance", "0.00")) if user else Decimal("0.00")
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        flash(describe_aws_error(exc), "error")
        return render_template(
            "market.html",
            stocks=[],
            sectors=[],
            query=query,
            sector_filter=sector_filter,
            cash_balance=Decimal("0.00"),
        )

    sectors = sorted({s.get("sector", "Other") for s in all_stocks})
    filtered = []
    for s in all_stocks:
        if sector_filter and s.get("sector", "") != sector_filter:
            continue
        if query:
            haystack = f"{s.get('symbol', '')} {s.get('company_name', '')} {s.get('sector', '')}".lower()
            if query not in haystack:
                continue
        filtered.append(s)

    return render_template(
        "market.html",
        stocks=filtered,
        sectors=sectors,
        query=query,
        sector_filter=sector_filter,
        cash_balance=cash_balance,
    )


@app.route("/stocks/<symbol>", methods=["GET", "POST"])
@login_required
def stock_detail(symbol: str):
    """View a stock quote and execute atomic BUY or SELL trades via DynamoDB Transactions."""
    clean_symbol = symbol.strip().upper()
    if not SYMBOL_REGEX.match(clean_symbol):
        flash("Invalid stock symbol.", "error")
        return redirect(url_for("market"))

    user_email = session["user_email"]
    user_id = session["user_id"]

    try:
        stock = fetch_stock(clean_symbol)
        if not stock:
            flash(f"Stock '{clean_symbol}' was not found.", "error")
            return redirect(url_for("market"))
        user = fetch_user(user_email)
        holding = fetch_user_holding(user_email, clean_symbol)
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        flash(describe_aws_error(exc), "error")
        return redirect(url_for("market"))

    if not user:
        session.clear()
        flash("Session expired. Please log in again.", "error")
        return redirect(url_for("login"))

    cash_balance = to_decimal(user.get("cash_balance", "0.00"))
    owned_shares = int(holding.get("shares", 0)) if holding else 0
    avg_cost = to_decimal(holding.get("avg_cost", "0.00")) if holding else Decimal("0.00")
    current_price = to_decimal(stock.get("current_price", "0.00"))

    if request.method == "POST":
        action = request.form.get("action", "").strip().upper()
        qty_raw = request.form.get("shares", "").strip()

        if action not in {"BUY", "SELL"}:
            flash("Invalid order action. Choose BUY or SELL.", "error")
            return redirect(url_for("stock_detail", symbol=clean_symbol))

        if not stock.get("is_active", True) and action == "BUY":
            flash(f"{clean_symbol} is currently inactive for new purchases.", "error")
            return redirect(url_for("stock_detail", symbol=clean_symbol))

        try:
            qty = int(qty_raw)
        except ValueError:
            flash("Share quantity must be a whole number.", "error")
            return redirect(url_for("stock_detail", symbol=clean_symbol))

        if qty < 1 or qty > 100000:
            flash("Share quantity must be between 1 and 100,000.", "error")
            return redirect(url_for("stock_detail", symbol=clean_symbol))

        if current_price <= Decimal("0.00"):
            flash("Invalid stock price; trade rejected.", "error")
            return redirect(url_for("stock_detail", symbol=clean_symbol))

        total_amount = (current_price * Decimal(qty)).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
        now_iso = utc_now_iso()
        tx_id = str(uuid.uuid4())
        tx_key = f"{now_iso}#{tx_id}"
        ddb_client = get_dynamodb_client()

        if action == "BUY":
            if cash_balance < total_amount:
                flash(
                    f"Insufficient cash balance (${cash_balance:,.2f}) for a "
                    f"${total_amount:,.2f} purchase.",
                    "error",
                )
                return redirect(url_for("stock_detail", symbol=clean_symbol))

            new_shares = owned_shares + qty
            new_balance = (cash_balance - total_amount).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
            new_avg_cost = (
                ((avg_cost * Decimal(owned_shares)) + total_amount) / Decimal(new_shares)
            ).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

            if owned_shares == 0:
                holding_op = {
                    "Put": {
                        "TableName": HOLDINGS_TABLE_NAME,
                        "Item": serialize_av(
                            {
                                "user_email": user_email,
                                "symbol": clean_symbol,
                                "shares": Decimal(new_shares),
                                "avg_cost": new_avg_cost,
                                "updated_at": now_iso,
                            }
                        ),
                        "ConditionExpression": "attribute_not_exists(shares) OR shares = :zero",
                        "ExpressionAttributeValues": serialize_av({":zero": Decimal(0)}),
                    }
                }
            else:
                holding_op = {
                    "Update": {
                        "TableName": HOLDINGS_TABLE_NAME,
                        "Key": serialize_av(
                            {"user_email": user_email, "symbol": clean_symbol}
                        ),
                        "UpdateExpression": (
                            "SET shares = :new_shares, avg_cost = :new_avg, updated_at = :now"
                        ),
                        "ConditionExpression": "shares = :expected_shares",
                        "ExpressionAttributeValues": serialize_av(
                            {
                                ":new_shares": Decimal(new_shares),
                                ":new_avg": new_avg_cost,
                                ":now": now_iso,
                                ":expected_shares": Decimal(owned_shares),
                            }
                        ),
                    }
                }

            transact_items = [
                {
                    "Update": {
                        "TableName": USERS_TABLE_NAME,
                        "Key": serialize_av({"email": user_email}),
                        "UpdateExpression": "SET cash_balance = cash_balance - :cost",
                        "ConditionExpression": "cash_balance >= :cost",
                        "ExpressionAttributeValues": serialize_av({":cost": total_amount}),
                    }
                },
                holding_op,
                {
                    "Put": {
                        "TableName": TRANSACTIONS_TABLE_NAME,
                        "Item": serialize_av(
                            {
                                "user_email": user_email,
                                "tx_key": tx_key,
                                "tx_id": tx_id,
                                "tx_type": "BUY",
                                "symbol": clean_symbol,
                                "shares": Decimal(qty),
                                "unit_price": current_price,
                                "total_amount": total_amount,
                                "balance_after": new_balance,
                                "status": "COMPLETED",
                                "sns_message_id": "PENDING",
                                "created_at": now_iso,
                            }
                        ),
                        "ConditionExpression": "attribute_not_exists(tx_key)",
                    }
                },
            ]

        else:  # SELL
            if owned_shares < qty:
                flash(
                    f"Cannot sell {qty} shares of {clean_symbol}; you own {owned_shares} shares.",
                    "error",
                )
                return redirect(url_for("stock_detail", symbol=clean_symbol))

            new_shares = owned_shares - qty
            new_balance = (cash_balance + total_amount).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )

            if new_shares == 0:
                holding_op = {
                    "Delete": {
                        "TableName": HOLDINGS_TABLE_NAME,
                        "Key": serialize_av(
                            {"user_email": user_email, "symbol": clean_symbol}
                        ),
                        "ConditionExpression": "shares = :expected_shares",
                        "ExpressionAttributeValues": serialize_av(
                            {":expected_shares": Decimal(owned_shares)}
                        ),
                    }
                }
            else:
                holding_op = {
                    "Update": {
                        "TableName": HOLDINGS_TABLE_NAME,
                        "Key": serialize_av(
                            {"user_email": user_email, "symbol": clean_symbol}
                        ),
                        "UpdateExpression": "SET shares = :new_shares, updated_at = :now",
                        "ConditionExpression": "shares = :expected_shares",
                        "ExpressionAttributeValues": serialize_av(
                            {
                                ":new_shares": Decimal(new_shares),
                                ":now": now_iso,
                                ":expected_shares": Decimal(owned_shares),
                            }
                        ),
                    }
                }

            transact_items = [
                {
                    "Update": {
                        "TableName": USERS_TABLE_NAME,
                        "Key": serialize_av({"email": user_email}),
                        "UpdateExpression": "SET cash_balance = cash_balance + :proceeds",
                        "ConditionExpression": "attribute_exists(email)",
                        "ExpressionAttributeValues": serialize_av(
                            {":proceeds": total_amount}
                        ),
                    }
                },
                holding_op,
                {
                    "Put": {
                        "TableName": TRANSACTIONS_TABLE_NAME,
                        "Item": serialize_av(
                            {
                                "user_email": user_email,
                                "tx_key": tx_key,
                                "tx_id": tx_id,
                                "tx_type": "SELL",
                                "symbol": clean_symbol,
                                "shares": Decimal(qty),
                                "unit_price": current_price,
                                "total_amount": total_amount,
                                "balance_after": new_balance,
                                "status": "COMPLETED",
                                "sns_message_id": "PENDING",
                                "created_at": now_iso,
                            }
                        ),
                        "ConditionExpression": "attribute_not_exists(tx_key)",
                    }
                },
            ]

        try:
            ddb_client.transact_write_items(TransactItems=transact_items)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code == "TransactionCanceledException":
                flash(
                    "Order could not be completed due to insufficient funds/shares or a "
                    "concurrent portfolio update. Please verify your balances and retry.",
                    "error",
                )
                return redirect(url_for("stock_detail", symbol=clean_symbol))
            flash(describe_aws_error(exc), "error")
            return redirect(url_for("stock_detail", symbol=clean_symbol))
        except (BotoCoreError, NoCredentialsError) as exc:
            flash(describe_aws_error(exc), "error")
            return redirect(url_for("stock_detail", symbol=clean_symbol))

        # Send non-sensitive trade notification via Amazon SNS
        sns_ok, msg_id, sns_err = publish_sns_alert(
            event_type=f"TRADE_{action}",
            user_id=user_id,
            subject=f"Stocker Trade Alert: {action} {qty} {clean_symbol}",
            body_lines=[
                f"Event: {action} Order Executed",
                f"Order ID: {tx_id}",
                f"Account ID: {user_id}",
                f"Symbol: {clean_symbol}",
                f"Shares: {qty}",
                f"Unit Price: ${current_price:,.2f}",
                f"Order Total: ${total_amount:,.2f}",
            ],
        )
        if sns_ok and msg_id:
            update_transaction_sns_id(user_email, tx_key, msg_id)
            flash(
                f"{action} order confirmed: {qty} shares of {clean_symbol} at "
                f"${current_price:,.2f} (${total_amount:,.2f}). "
                f"SNS accepted alert (MessageId: {msg_id}).",
                "success",
            )
        else:
            update_transaction_sns_id(user_email, tx_key, "NOT_SENT")
            flash(
                f"{action} order confirmed: {qty} shares of {clean_symbol} at "
                f"${current_price:,.2f} (${total_amount:,.2f}). "
                f"(SNS notification note: {sns_err})",
                "warning",
            )

        return redirect(url_for("dashboard"))

    return render_template(
        "stock_detail.html",
        stock=stock,
        cash_balance=cash_balance,
        owned_shares=owned_shares,
        avg_cost=avg_cost,
        current_price=current_price,
    )


@app.route("/deposit", methods=["POST"])
@login_required
def deposit_cash():
    """Add virtual USD cash to the trader's balance atomically."""
    user_email = session["user_email"]
    user_id = session["user_id"]
    amount_raw = request.form.get("amount", "").strip()

    try:
        amount = to_decimal(amount_raw)
    except (InvalidOperation, ValueError):
        flash("Enter a valid dollar amount (for example: 1000.00).", "error")
        return redirect(url_for("dashboard"))

    if amount < Decimal("1.00") or amount > Decimal("100000.00"):
        flash("Deposit amount must be between $1.00 and $100,000.00.", "error")
        return redirect(url_for("dashboard"))

    try:
        user = fetch_user(user_email)
        if not user:
            flash("User account not found.", "error")
            return redirect(url_for("dashboard"))
        current_balance = to_decimal(user.get("cash_balance", "0.00"))
        new_balance = (current_balance + amount).quantize(
            Decimal("0.01"), rounding=ROUND_HALF_UP
        )
        now_iso = utc_now_iso()
        tx_id = str(uuid.uuid4())
        tx_key = f"{now_iso}#{tx_id}"

        ddb_client = get_dynamodb_client()
        ddb_client.transact_write_items(
            TransactItems=[
                {
                    "Update": {
                        "TableName": USERS_TABLE_NAME,
                        "Key": serialize_av({"email": user_email}),
                        "UpdateExpression": "SET cash_balance = cash_balance + :amt",
                        "ConditionExpression": "attribute_exists(email)",
                        "ExpressionAttributeValues": serialize_av({":amt": amount}),
                    }
                },
                {
                    "Put": {
                        "TableName": TRANSACTIONS_TABLE_NAME,
                        "Item": serialize_av(
                            {
                                "user_email": user_email,
                                "tx_key": tx_key,
                                "tx_id": tx_id,
                                "tx_type": "DEPOSIT",
                                "symbol": "USD",
                                "shares": Decimal(0),
                                "unit_price": Decimal("1.00"),
                                "total_amount": amount,
                                "balance_after": new_balance,
                                "status": "COMPLETED",
                                "sns_message_id": "PENDING",
                                "created_at": now_iso,
                            }
                        ),
                        "ConditionExpression": "attribute_not_exists(tx_key)",
                    }
                },
            ]
        )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        flash(describe_aws_error(exc), "error")
        return redirect(url_for("dashboard"))

    sns_ok, msg_id, sns_err = publish_sns_alert(
        event_type="CASH_DEPOSIT",
        user_id=user_id,
        subject="Stocker Alert: Virtual Cash Deposit Recorded",
        body_lines=[
            "Event: Virtual Cash Deposit",
            f"Transaction ID: {tx_id}",
            f"Account ID: {user_id}",
            f"Deposit Amount: ${amount:,.2f}",
        ],
    )
    if sns_ok and msg_id:
        update_transaction_sns_id(user_email, tx_key, msg_id)
        flash(
            f"Added ${amount:,.2f} virtual cash. SNS accepted alert (MessageId: {msg_id}).",
            "success",
        )
    else:
        update_transaction_sns_id(user_email, tx_key, "NOT_SENT")
        flash(
            f"Added ${amount:,.2f} virtual cash. (SNS notification note: {sns_err})",
            "warning",
        )

    return redirect(url_for("dashboard"))


@app.route("/transactions")
@login_required
def transactions():
    """Display paginated transaction history using DynamoDB LastEvaluatedKey."""
    user_email = session["user_email"]
    cursor_token = request.args.get("cursor")
    start_key = decode_page_token(cursor_token)

    try:
        tx_items, last_key = fetch_user_transactions(
            user_email, limit=15, start_key=start_key
        )
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        flash(describe_aws_error(exc), "error")
        tx_items, last_key = [], None

    next_cursor = encode_page_token(last_key)
    return render_template(
        "transactions.html",
        transactions=tx_items,
        next_cursor=next_cursor,
        has_cursor=bool(cursor_token),
    )


# ---------------------------------------------------------------------------
# Account, SNS Subscription & Password Management
# ---------------------------------------------------------------------------
@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    """View account metadata, request SNS email subscription, or update password."""
    user_email = session["user_email"]
    user_id = session["user_id"]

    try:
        user = fetch_user(user_email)
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        flash(describe_aws_error(exc), "error")
        user = None

    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "subscribe_sns":
            ok, msg = subscribe_email_to_sns(user_email, user_id)
            flash(msg, "success" if ok else "error")
            return redirect(url_for("account"))

        if action == "change_password":
            current_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            confirm_pw = request.form.get("confirm_password", "")

            if not user or not check_password_hash(user.get("password_hash", ""), current_pw):
                flash("Current password is incorrect.", "error")
                return redirect(url_for("account"))
            if len(new_pw) < 8 or len(new_pw) > 128:
                flash("New password must be between 8 and 128 characters.", "error")
                return redirect(url_for("account"))
            if new_pw != confirm_pw:
                flash("New passwords do not match.", "error")
                return redirect(url_for("account"))

            try:
                ddb = get_dynamodb_resource()
                ddb.Table(USERS_TABLE_NAME).update_item(
                    Key={"email": user_email},
                    UpdateExpression="SET password_hash = :ph",
                    ExpressionAttributeValues={":ph": generate_password_hash(new_pw)},
                )
                flash("Password updated successfully.", "success")
            except (ClientError, BotoCoreError, NoCredentialsError) as exc:
                flash(describe_aws_error(exc), "error")
            return redirect(url_for("account"))

        flash("Unknown account action.", "error")
        return redirect(url_for("account"))

    return render_template(
        "account.html",
        user=user,
        sns_configured=is_sns_configured(),
        sns_topic_arn=SNS_TOPIC_ARN if is_sns_configured() else "Not configured",
    )


# ---------------------------------------------------------------------------
# Admin Console Routes
# ---------------------------------------------------------------------------
@app.route("/admin", methods=["GET", "POST"])
@admin_required
def admin_panel():
    """Manage stock catalog listings, market prices, and AWS connectivity checks."""
    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "upsert_stock":
            symbol = request.form.get("symbol", "").strip().upper()
            company_name = request.form.get("company_name", "").strip()
            sector = request.form.get("sector", "").strip() or "General"
            price_raw = request.form.get("current_price", "").strip()
            change_raw = request.form.get("day_change_pct", "0.00").strip() or "0.00"
            is_active = request.form.get("is_active") == "on"

            if not SYMBOL_REGEX.match(symbol):
                flash("Ticker symbol must be 1-10 uppercase characters (A-Z, 0-9, ., -).", "error")
                return redirect(url_for("admin_panel"))
            if len(company_name) < 2 or len(company_name) > 100:
                flash("Company name must be between 2 and 100 characters.", "error")
                return redirect(url_for("admin_panel"))
            try:
                price = to_decimal(price_raw)
                change_pct = to_decimal(change_raw)
            except (InvalidOperation, ValueError):
                flash("Enter valid numeric values for price and day change %.", "error")
                return redirect(url_for("admin_panel"))

            if price < Decimal("0.01") or price > Decimal("1000000.00"):
                flash("Stock price must be between $0.01 and $1,000,000.00.", "error")
                return redirect(url_for("admin_panel"))

            try:
                ddb = get_dynamodb_resource()
                ddb.Table(STOCKS_TABLE_NAME).put_item(
                    Item={
                        "symbol": symbol,
                        "company_name": company_name,
                        "sector": sector[:60],
                        "current_price": price,
                        "day_change_pct": change_pct,
                        "is_active": is_active,
                        "updated_at": utc_now_iso(),
                    }
                )
                flash(
                    f"Saved stock {symbol} ({company_name}) at ${price:,.2f}.",
                    "success",
                )
            except (ClientError, BotoCoreError, NoCredentialsError) as exc:
                flash(describe_aws_error(exc), "error")
            return redirect(url_for("admin_panel"))

        if action == "update_price":
            symbol = request.form.get("symbol", "").strip().upper()
            price_raw = request.form.get("current_price", "").strip()
            is_active = request.form.get("is_active") == "true"

            if not SYMBOL_REGEX.match(symbol):
                flash("Invalid symbol.", "error")
                return redirect(url_for("admin_panel"))
            try:
                price = to_decimal(price_raw)
                if price < Decimal("0.01") or price > Decimal("1000000.00"):
                    raise ValueError("Out of range")
            except (InvalidOperation, ValueError):
                flash("Enter a valid price between $0.01 and $1,000,000.00.", "error")
                return redirect(url_for("admin_panel"))

            try:
                ddb = get_dynamodb_resource()
                ddb.Table(STOCKS_TABLE_NAME).update_item(
                    Key={"symbol": symbol},
                    UpdateExpression=(
                        "SET current_price = :p, is_active = :act, updated_at = :now"
                    ),
                    ConditionExpression="attribute_exists(symbol)",
                    ExpressionAttributeValues={
                        ":p": price,
                        ":act": is_active,
                        ":now": utc_now_iso(),
                    },
                )
                flash(f"Updated {symbol} price to ${price:,.2f}.", "success")
            except (ClientError, BotoCoreError, NoCredentialsError) as exc:
                flash(describe_aws_error(exc), "error")
            return redirect(url_for("admin_panel"))

    stocks: list[dict[str, Any]] = []
    aws_status = {
        "dynamodb_tables": {},
        "sns_configured": is_sns_configured(),
        "sns_status": "Not configured",
    }

    try:
        stocks = fetch_all_stocks(active_only=False)
        ddb_client = get_dynamodb_client()
        for tbl_name in [
            USERS_TABLE_NAME,
            STOCKS_TABLE_NAME,
            HOLDINGS_TABLE_NAME,
            TRANSACTIONS_TABLE_NAME,
        ]:
            try:
                desc = ddb_client.describe_table(TableName=tbl_name)
                aws_status["dynamodb_tables"][tbl_name] = desc["Table"]["TableStatus"]
            except Exception as exc:
                aws_status["dynamodb_tables"][tbl_name] = describe_aws_error(exc)
    except (ClientError, BotoCoreError, NoCredentialsError) as exc:
        flash(describe_aws_error(exc), "error")

    if is_sns_configured():
        try:
            sns = get_sns_client()
            attrs = sns.get_topic_attributes(TopicArn=SNS_TOPIC_ARN)
            confirmed = attrs.get("Attributes", {}).get("SubscriptionsConfirmed", "0")
            pending = attrs.get("Attributes", {}).get("SubscriptionsPending", "0")
            aws_status["sns_status"] = (
                f"Reachable (Confirmed: {confirmed}, Pending: {pending})"
            )
        except Exception as exc:
            aws_status["sns_status"] = describe_aws_error(exc)

    return render_template("admin.html", stocks=stocks, aws_status=aws_status)


# ---------------------------------------------------------------------------
# Error Handlers
# ---------------------------------------------------------------------------
@app.errorhandler(403)
def forbidden(err):
    """Handle CSRF or authorization 403 errors cleanly."""
    flash(getattr(err, "description", "Access forbidden."), "error")
    return redirect(url_for("index"))


@app.errorhandler(404)
def not_found(_err):
    """Handle missing routes cleanly."""
    flash("The requested page was not found.", "warning")
    return redirect(url_for("index"))


@app.errorhandler(500)
def server_error(_err):
    """Handle unexpected server errors without leaking stack traces."""
    logger.exception("Unhandled application error")
    flash("An unexpected error occurred. Check application logs for details.", "error")
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Secure Flask CLI Initialization Commands
# ---------------------------------------------------------------------------
@app.cli.command("seed-stocks")
def seed_stocks_command():
    """Seed sample stock listings into StockerStocks without overwriting existing ones."""
    ddb = get_dynamodb_resource()
    table = ddb.Table(STOCKS_TABLE_NAME)
    now_iso = utc_now_iso()
    created = 0
    skipped = 0

    for symbol, company_name, sector, price_str, change_str in DEFAULT_SEED_STOCKS:
        try:
            table.put_item(
                Item={
                    "symbol": symbol,
                    "company_name": company_name,
                    "sector": sector,
                    "current_price": Decimal(price_str),
                    "day_change_pct": Decimal(change_str),
                    "is_active": True,
                    "updated_at": now_iso,
                },
                ConditionExpression="attribute_not_exists(symbol)",
            )
            created += 1
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                skipped += 1
            else:
                raise SystemExit(f"Failed seeding {symbol}: {describe_aws_error(exc)}")

    print(f"Seed complete: {created} stocks added, {skipped} already existed.")


@app.cli.command("create-admin")
def create_admin_command():
    """Create or promote an administrator account securely via interactive CLI."""
    import getpass

    email = input("Admin email: ").strip().lower()
    if not EMAIL_REGEX.match(email):
        raise SystemExit("Invalid email address.")
    full_name = input("Admin full name: ").strip()
    if len(full_name) < 2:
        raise SystemExit("Full name must be at least 2 characters.")
    password = getpass.getpass("Admin password (min 8 chars): ")
    if len(password) < 8:
        raise SystemExit("Password must be at least 8 characters.")
    confirm = getpass.getpass("Confirm password: ")
    if password != confirm:
        raise SystemExit("Passwords do not match.")

    ddb = get_dynamodb_resource()
    table = ddb.Table(USERS_TABLE_NAME)
    user_id = str(uuid.uuid4())
    now_iso = utc_now_iso()

    table.put_item(
        Item={
            "email": email,
            "user_id": user_id,
            "full_name": full_name,
            "password_hash": generate_password_hash(password),
            "role": "admin",
            "cash_balance": DEFAULT_STARTING_CASH,
            "created_at": now_iso,
        }
    )
    print(f"Administrator account ready for {email} (user_id={user_id}).")


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_ENV", "production").strip().lower() == "development"
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=debug_mode)
