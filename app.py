
import os
import re
import hashlib
import json
import urllib.request
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from zoneinfo import ZoneInfo
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session
)
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError
from bson.objectid import ObjectId
from bson.decimal128 import Decimal128
from dotenv import load_dotenv
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

# Load environment variables
load_dotenv()

app = Flask(__name__)

app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("SECRET_KEY is missing from .env")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# MongoDB connection
MONGO_URI = os.getenv("MONGO_URI")

if not MONGO_URI:
    raise RuntimeError("MONGO_URI is missing from .env")

client = MongoClient(
    MONGO_URI,
    serverSelectionTimeoutMS=10000
)

db = client["SAVEWISE"]

users_collection = db["users"]
savings_collection = db["savings_transactions"]


def normalize_bank_message(message):
    """Normalize a bank message for duplicate detection."""
    return " ".join(message.split()).casefold()


def bank_message_fingerprint(message):
    normalized = normalize_bank_message(message)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


# Unique email addresses
users_collection.create_index("email", unique=True)

# Prevent duplicate bank references for the same user
savings_collection.create_index(
    [("user_id", 1), ("reference", 1)],
    unique=True,
    partialFilterExpression={"reference": {"$type": "string"}}
)

# Prevent duplicate pasted bank messages for the same user
savings_collection.create_index(
    [("user_id", 1), ("bank_message_hash", 1)],
    unique=True,
    partialFilterExpression={
        "bank_message_hash": {"$type": "string"}
    }
)

# Login protection decorator


def login_required(route_function):

    @wraps(route_function)
    def decorated_function(*args, **kwargs):

        if "user_id" not in session:
            flash("Please log in to continue.", "error")
            return redirect(url_for("login"))

        return route_function(*args, **kwargs)

    return decorated_function


# Homepage
@app.route("/")
def home():
    return render_template("home.html")


# Registration
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name or not email or not password or not confirm_password:
            flash("Please fill in all the fields.", "error")
            return redirect(url_for("register"))

        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            flash("Please enter a valid email address.", "error")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Your password must contain at least 8 characters.", "error")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Your passwords do not match.", "error")
            return redirect(url_for("register"))

        user = {
            "name": name,
            "email": email,
            "password_hash": generate_password_hash(password),
            "created_at": datetime.now(timezone.utc)
        }

        try:
            users_collection.insert_one(user)

            flash("Account created successfully! You can now log in.", "success")
            return redirect(url_for("login"))

        except DuplicateKeyError:
            flash("An account with this email already exists.", "error")
            return redirect(url_for("register"))

        except Exception:
            app.logger.exception("Registration failed")
            flash("Something went wrong. Please try again.", "error")
            return redirect(url_for("register"))

    return render_template("register.html")


# Login
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Enter your email and password.", "error")
            return redirect(url_for("login"))

        user = users_collection.find_one({"email": email})

        if user and check_password_hash(user["password_hash"], password):

            session.clear()
            session["user_id"] = str(user["_id"])
            session["user_name"] = user["name"]
            session["user_email"] = user["email"]

            flash("Welcome back!", "success")
            return redirect(url_for("dashboard"))

        flash("Incorrect email or password.", "error")
        return redirect(url_for("login"))

    return render_template("login.html")

# SAVEWISE Settings


@app.route("/settings")
@login_required
def settings():

    user = users_collection.find_one({
        "_id": ObjectId(session["user_id"])
    })

    if not user:
        session.clear()
        flash("Please log in again.", "error")
        return redirect(url_for("login"))

    return render_template(
        "settings.html",
        user=user
    )


# Clear all savings data
@app.route("/clear-all-data", methods=["POST"])
@login_required
def clear_all_data():

    password = request.form.get("password", "")
    confirmation = request.form.get("confirmation", "").strip()

    user_id = session.get("user_id")

    user = users_collection.find_one({
        "_id": ObjectId(user_id)
    })

    if not user:
        session.clear()
        flash("Please log in again.", "error")
        return redirect(url_for("login"))

    # Verify the account password
    if not check_password_hash(user["password_hash"], password):
        flash("Incorrect password. Your data has not been cleared.", "error")
        return redirect(url_for("settings"))

    # Require explicit confirmation
    if confirmation != "CLEAR":
        flash("Type CLEAR exactly to confirm.", "error")
        return redirect(url_for("settings"))

    # Delete only this user's savings transactions
    result = savings_collection.delete_many({
        "user_id": user_id
    })

    flash(
        f"Your savings data has been cleared. "
        f"{result.deleted_count} transaction(s) removed.",
        "success"
    )

    return redirect(url_for("dashboard"))


# Private dashboard


@app.route("/dashboard")
@login_required
def dashboard():

    user = users_collection.find_one({
        "_id": ObjectId(session["user_id"])
    })

    if not user:
        session.clear()
        flash("Your account could not be found. Please log in again.", "error")
        return redirect(url_for("login"))

    # Only retrieve the logged-in user's savings
    savings = list(savings_collection.find({
        "user_id": str(user["_id"])
    }).sort("created_at", -1))

    # Calculate a separate balance for each currency
    balances = {}

    for transaction in savings:
        currency = transaction["currency"]
        amount = transaction["amount"].to_decimal()

        if transaction["type"] == "deposit":
            balances[currency] = (
                balances.get(currency, Decimal("0")) + amount
            )

        elif transaction["type"] == "withdrawal":
            balances[currency] = (
                balances.get(currency, Decimal("0")) - amount
            )

            # Load saved display currency
    display_currency = user.get("display_currency", "KES")

    currency_symbols = {
        "KES": "Ksh",
        "USD": "$",
        "GBP": "£",
        "EUR": "€",
        "UGX": "USh",
        "TZS": "TSh",
        "ZAR": "R",
        "CAD": "C$",
        "AUD": "A$"
    }
    display_symbol = currency_symbols.get(display_currency, display_currency)

    # Convert all currency balances into the selected currency
    converted_balance = Decimal("0")
    conversion_available = False
    conversion_date = None

    try:
        api_url = "https://open.er-api.com/v6/latest/KES"

        with urllib.request.urlopen(api_url, timeout=10) as response:
            exchange_data = json.loads(response.read().decode("utf-8"))

        if exchange_data.get("result") == "success":

            rates = exchange_data.get("rates", {})

            target_rate = rates.get(display_currency)

            if target_rate is not None:

                conversion_available = True
                conversion_date = exchange_data.get("time_last_update_utc")

                for currency, balance in balances.items():

                    source_rate = rates.get(currency)

                    if source_rate is None:
                        conversion_available = False
                        break

                    converted_balance += (
                        balance * Decimal(str(target_rate))
                        / Decimal(str(source_rate))
                    )

    except Exception as e:
        print("Currency conversion error:", e)

        # Load saved dashboard preferences
    hide_balances = user.get("hide_balances", True)
    display_currency = user.get("display_currency", "KES")

    return render_template(
        "dashboard.html",
        user=user,
        savings=savings,
        balances=balances,
        hide_balances=hide_balances,
        display_currency=display_currency,
        converted_balance=converted_balance,
        conversion_available=conversion_available,
        conversion_date=conversion_date,
        display_symbol=display_symbol
    )


# Record savings deposit
@app.route("/deposit", methods=["POST"])
@login_required
def deposit():

    try:
        amount_text = request.form.get("amount", "").strip()
        currency = request.form.get("currency", "").strip().upper()
        source = request.form.get("source", "").strip()
        depositor_name = request.form.get("depositor_name", "").strip()
        reference = request.form.get("reference", "").strip()
        deposit_date = request.form.get("deposit_date", "").strip()
        deposit_time = request.form.get("deposit_time", "").strip()
        bank_message = request.form.get("bank_message", "").strip()

        if not all([
            amount_text, currency, source, depositor_name,
            deposit_date, deposit_time
        ]):
            flash("Please complete all required deposit fields.", "error")
            return redirect(url_for("dashboard"))

        try:
            amount = Decimal(amount_text)
        except InvalidOperation:
            flash("Please enter a valid deposit amount.", "error")
            return redirect(url_for("dashboard"))

        if not amount.is_finite() or amount <= 0:
            flash("The deposit amount must be greater than zero.", "error")
            return redirect(url_for("dashboard"))

        if len(currency) != 3 or not currency.isalpha():
            flash("Enter a valid three-letter currency code.", "error")
            return redirect(url_for("dashboard"))

        if len(amount.as_tuple().digits) > 15:
            flash("The amount is too large.", "error")
            return redirect(url_for("dashboard"))

        try:
            local_datetime = datetime.strptime(
                f"{deposit_date} {deposit_time}",
                "%Y-%m-%d %H:%M"
            ).replace(tzinfo=ZoneInfo("Africa/Nairobi"))

            transaction_datetime = local_datetime.astimezone(timezone.utc)

        except ValueError:
            flash("Please enter a valid deposit date and time.", "error")
            return redirect(url_for("dashboard"))

        user_id = session["user_id"]

        # Check duplicate transaction reference
        if reference:
            duplicate = savings_collection.find_one({
                "user_id": user_id,
                "reference": reference
            })

            if duplicate:
                flash(
                    "This transaction reference has already been recorded.",
                    "error"
                )
                return redirect(url_for("dashboard"))

        # Check duplicate pasted bank message
        message_hash = None

        if bank_message:
            message_hash = bank_message_fingerprint(bank_message)

            # Check messages saved with the new fingerprint
            duplicate_message = savings_collection.find_one({
                "user_id": user_id,
                "bank_message_hash": message_hash
            })

            if duplicate_message:
                flash(
                    "This bank message has already been recorded.",
                    "error"
                )
                return redirect(url_for("dashboard"))

            # Check older records saved before fingerprint protection
            old_messages = savings_collection.find({
                "user_id": user_id,
                "bank_message": {"$type": "string"}
            })

            normalized_message = normalize_bank_message(bank_message)

            for old_transaction in old_messages:
                old_message = old_transaction.get("bank_message", "")

                if normalize_bank_message(old_message) == normalized_message:
                    flash(
                        "This bank message has already been recorded.",
                        "error"
                    )
                    return redirect(url_for("dashboard"))

        transaction = {
            "user_id": user_id,
            "type": "deposit",
            "amount": Decimal128(amount),
            "currency": currency,
            "source": source,
            "depositor_name": depositor_name,
            "transaction_date": transaction_datetime,
            "created_at": datetime.now(timezone.utc),
            "receipt_number": "SW-" + os.urandom(6).hex().upper()
        }

        if reference:
            transaction["reference"] = reference

        if bank_message:
            transaction["bank_message"] = bank_message
            transaction["bank_message_hash"] = message_hash

        savings_collection.insert_one(transaction)

        flash(
            "Your savings deposit has been recorded successfully.",
            "success"
        )

        return redirect(
            url_for(
                "deposit_receipt",
                receipt_number=transaction["receipt_number"]
            )
        )

    except DuplicateKeyError:
        flash(
            "This transaction or bank message has already been recorded.",
            "error"
        )

    except Exception:
        app.logger.exception("Deposit recording failed")
        flash(
            "Unable to record the deposit. Please try again.",
            "error"
        )

    return redirect(url_for("dashboard"))

# Save dashboard preferences


@app.route("/save-dashboard-preferences", methods=["POST"])
@login_required
def save_dashboard_preferences():

    hide_balances = request.form.get("hide_balances", "true").lower() == "true"
    display_currency = request.form.get("display_currency", "KES").upper()

    allowed_currencies = [
        "KES", "USD", "GBP", "EUR", "UGX",
        "TZS", "ZAR", "CAD", "AUD"
    ]

    if display_currency not in allowed_currencies:
        flash("Please select a valid display currency.", "error")
        return redirect(url_for("dashboard"))

    users_collection.update_one(
        {"_id": ObjectId(session["user_id"])},
        {
            "$set": {
                "hide_balances": hide_balances,
                "display_currency": display_currency
            }
        }
    )

    return redirect(url_for("dashboard"))


# Record savings withdrawal
@app.route("/withdraw", methods=["POST"])
@login_required
def withdraw():

    class InsufficientBalanceError(Exception):
        pass

    try:
        amount_text = request.form.get("amount", "").strip()
        currency = request.form.get("currency", "").strip().upper()
        source = request.form.get("source", "").strip()
        withdraw_date = request.form.get("withdraw_date", "").strip()
        withdrawer_name = request.form.get("withdrawer_name", "").strip()
        withdraw_time = request.form.get("withdraw_time", "").strip()

        if not all([
            amount_text, currency, source,
            withdrawer_name, withdraw_date, withdraw_time
        ]):

            flash("Please complete all required withdrawal fields.", "error")
            return redirect(url_for("dashboard"))

        # Validate withdrawing person's name
        if len(withdrawer_name) > 100:
            flash("The withdrawing person's name is too long.", "error")
            return redirect(url_for("dashboard"))

        try:
            amount = Decimal(amount_text)
        except InvalidOperation:
            flash("Please enter a valid withdrawal amount.", "error")
            return redirect(url_for("dashboard"))

        if not amount.is_finite() or amount <= 0:
            flash("The withdrawal amount must be greater than zero.", "error")
            return redirect(url_for("dashboard"))

        if len(currency) != 3 or not currency.isalpha():
            flash("Enter a valid three-letter currency code.", "error")
            return redirect(url_for("dashboard"))

        if len(amount.as_tuple().digits) > 15:
            flash("The amount is too large.", "error")
            return redirect(url_for("dashboard"))

        try:
            local_datetime = datetime.strptime(
                f"{withdraw_date} {withdraw_time}",
                "%Y-%m-%d %H:%M"
            ).replace(tzinfo=ZoneInfo("Africa/Nairobi"))

            transaction_datetime = local_datetime.astimezone(timezone.utc)

        except ValueError:
            flash("Please enter a valid withdrawal date and time.", "error")
            return redirect(url_for("dashboard"))

        user_id = session["user_id"]

        transaction = {
            "user_id": user_id,
            "type": "withdrawal",
            "amount": Decimal128(amount),
            "currency": currency,
            "source": source,
            "withdrawer_name": withdrawer_name,
            "transaction_date": transaction_datetime,
            "created_at": datetime.now(timezone.utc),
            "receipt_number": "SW-" + os.urandom(6).hex().upper()
        }

        def record_withdrawal(mongo_session):

            # This shared user-document update serializes concurrent
            # withdrawal transactions for this account.
            user_update = users_collection.update_one(
                {"_id": ObjectId(user_id)},
                {"$inc": {"withdrawal_version": 1}},
                session=mongo_session
            )

            if user_update.matched_count != 1:
                raise ValueError("User account not found.")

            # Calculate available balance for this user and currency only.
            existing_transactions = savings_collection.find(
                {
                    "user_id": user_id,
                    "currency": currency
                },
                session=mongo_session
            )

            available_balance = Decimal("0")

            for existing in existing_transactions:
                existing_amount = existing["amount"].to_decimal()

                if existing["type"] == "deposit":
                    available_balance += existing_amount

                elif existing["type"] == "withdrawal":
                    available_balance -= existing_amount

            if amount > available_balance:
                raise InsufficientBalanceError()

            savings_collection.insert_one(
                transaction,
                session=mongo_session
            )

        # Both the balance check and withdrawal insertion happen
        # inside one MongoDB transaction.
        with client.start_session() as mongo_session:
            mongo_session.with_transaction(record_withdrawal)

        flash(
            "Your withdrawal has been recorded successfully.",
            "success"
        )

        return redirect(
            url_for(
                "withdrawal_receipt",
                receipt_number=transaction["receipt_number"]
            )
        )

    except InsufficientBalanceError:
        flash(
            "Insufficient balance. You cannot withdraw more than your available savings.",
            "error"
        )

    except Exception:
        app.logger.exception("Withdrawal recording failed")
        flash(
            "Unable to record the withdrawal. Please try again.",
            "error"
        )

    return redirect(url_for("dashboard"))


# View and print deposit receipt
@app.route("/receipt/<receipt_number>")
@login_required
def deposit_receipt(receipt_number):

    transaction = savings_collection.find_one({
        "user_id": session["user_id"],
        "receipt_number": receipt_number,
        "type": "deposit"
    })

    if not transaction:
        flash("Receipt not found.", "error")
        return redirect(url_for("dashboard"))

    user = users_collection.find_one({
        "_id": ObjectId(session["user_id"])
    })

    if not user:
        session.clear()
        return redirect(url_for("login"))

    return render_template(
        "receipt.html",
        transaction=transaction,
        user=user
    )

    # View and print withdrawal receipt


@app.route("/withdrawal-receipt/<receipt_number>")
@login_required
def withdrawal_receipt(receipt_number):

    transaction = savings_collection.find_one({
        "user_id": session["user_id"],
        "receipt_number": receipt_number,
        "type": "withdrawal"
    })

    if not transaction:
        flash("Withdrawal receipt not found.", "error")
        return redirect(url_for("dashboard"))

    user = users_collection.find_one({
        "_id": ObjectId(session["user_id"])
    })

    if not user:
        session.clear()
        return redirect(url_for("login"))

    return render_template(
        "receipt.html",
        transaction=transaction,
        user=user
    )


# Logout


@app.route("/logout", methods=["POST"])
@login_required
def logout():

    session.clear()
    flash("You have logged out successfully.", "success")

    return redirect(url_for("login"))


if __name__ == "__main__":

    try:
        client.admin.command("ping")
        print("MongoDB connected successfully!")
        print("SAVEWISE database is ready.")
    except Exception as e:
        print("MongoDB connection failed:")
        print(e)

    app.run(debug=True)
