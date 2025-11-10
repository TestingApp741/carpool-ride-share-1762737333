import os
import sys
import argparse
import logging
import random
from pathlib import Path
from flask import Flask, jsonify, send_from_directory, request, Blueprint, abort
from werkzeug.exceptions import HTTPException

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Initialize logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s"
)
logger = logging.getLogger("carpool_app")

# Blueprints for modular route organization
auth_bp = Blueprint('auth', __name__, url_prefix='/api/auth')
rides_bp = Blueprint('rides', __name__, url_prefix='/api/rides')
messages_bp = Blueprint('messages', __name__, url_prefix='/api/messages')
admin_bp = Blueprint('admin', __name__, url_prefix='/api/admin')

# Simulated in-memory data stores for demonstration purposes
_users = {}
_sessions = {}
_rides = {}
_messages = {}
_reviews = {}
_admin_reports = {}

def create_app():
    app = Flask(__name__)
    app.config['JSON_SORT_KEYS'] = False
    app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', os.urandom(24))

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(rides_bp)
    app.register_blueprint(messages_bp)
    app.register_blueprint(admin_bp)

    # Error handlers
    @app.errorhandler(HTTPException)
    def handle_http_exception(e):
        response = e.get_response()
        response.data = jsonify({
            "error": e.name,
            "description": e.description
        }).data
        response.content_type = "application/json"
        return response, e.code

    @app.errorhandler(Exception)
    def handle_unexpected_error(e):
        logger.exception("Unhandled exception: %s", e)
        return jsonify({"error": "Internal Server Error"}), 500

    # Health check endpoint
    @app.route('/api/health', methods=['GET'])
    def health_check():
        return jsonify({"status": "ok"})

    # Serve smoke-test HTML at root
    @app.route('/', methods=['GET'])
    def serve_landing_page():
        base_dir = Path(__file__).resolve().parent
        filename = 'test_index.html'
        if not (base_dir / filename).is_file():
            logger.error(f"Landing page file '{filename}' not found in {base_dir}")
            abort(404, description="Landing page not found")
        return send_from_directory(base_dir, filename)

    return app

# --- Authentication Blueprint Implementation ---

from werkzeug.security import generate_password_hash, check_password_hash
import uuid
import re

def validate_email(email: str) -> bool:
    # Basic email regex validation
    pattern = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    return re.match(pattern, email) is not None

@auth_bp.route('/register', methods=['POST'])
def register():
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify({"error": "Invalid JSON payload"}), 400

    email = data.get('email', '').strip().lower()
    password = data.get('password', '')
    social_login = data.get('social_login', None)  # e.g. {"provider": "google", "token": "..."}
    profile = data.get('profile', {})

    if social_login:
        # Simulate social login registration flow
        provider = social_login.get('provider')
        token = social_login.get('token')
        if not provider or not token:
            return jsonify({"error": "Invalid social login data"}), 400
        # For demo, accept any token, generate user id
        user_id = str(uuid.uuid4())
        _users[user_id] = {
            "id": user_id,
            "email": None,
            "password_hash": None,
            "social_provider": provider,
            "profile": profile,
        }
        logger.info(f"Registered new social user {user_id} via {provider}")
        return jsonify({"message": "User registered via social login", "user_id": user_id}), 201

    # Email/password registration
    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400
    if not validate_email(email):
        return jsonify({"error": "Invalid email format"}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400

    # Check if email already registered
    if any(u.get("email") == email for u in _users.values()):
        return jsonify({"error": "Email already registered"}), 409

    user_id = str(uuid.uuid4())
    password_hash = generate_password_hash(password)
    _users[user_id] = {
        "id": user_id,
        "email": email,
        "password_hash": password_hash,
        "social_provider": None,
        "profile": profile,
    }
    logger.info(f"Registered new user {user_id} with email {email}")
    return jsonify({"message": "User registered successfully", "user_id": user_id}), 201

@auth_bp.route('/login', methods=['POST'])
def login():
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify({"error": "Invalid JSON payload"}), 400

    email = data.get('email', '').strip().lower()
    password = data.get('password', '')
    social_login = data.get('social_login', None)

    if social_login:
        provider = social_login.get('provider')
        token = social_login.get('token')
        if not provider or not token:
            return jsonify({"error": "Invalid social login data"}), 400
        # For demo, find user by social provider (simulate token verification)
        user = next((u for u in _users.values() if u.get("social_provider") == provider), None)
        if not user:
            return jsonify({"error": "Social user not found"}), 404
        session_token = str(uuid.uuid4())
        _sessions[session_token] = user["id"]
        logger.info(f"User {user['id']} logged in via social provider {provider}")
        return jsonify({"message": "Login successful", "session_token": session_token})

    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400

    user = next((u for u in _users.values() if u.get("email") == email), None)
    if not user or not user.get("password_hash"):
        return jsonify({"error": "Invalid credentials"}), 401
    if not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid credentials"}), 401

    session_token = str(uuid.uuid4())
    _sessions[session_token] = user["id"]
    logger.info(f"User {user['id']} logged in with email {email}")
    return jsonify({"message": "Login successful", "session_token": session_token})

@auth_bp.route('/logout', methods=['POST'])
def logout():
    auth_header = request.headers.get('Authorization', '')
    token = None
    if auth_header.startswith('Bearer '):
        token = auth_header[7:]
    if not token or token not in _sessions:
        return jsonify({"error": "Invalid or missing session token"}), 401
    user_id = _sessions.pop(token)
    logger.info(f"User {user_id} logged out")
    return jsonify({"message": "Logout successful"})

def authenticate_request():
    auth_header = request.headers.get('Authorization', '')
    if not auth_header.startswith('Bearer '):
        abort(401, description="Missing or invalid Authorization header")
    token = auth_header[7:]
    user_id = _sessions.get(token)
    if not user_id:
        abort(401, description="Invalid or expired session token")
    user = _users.get(user_id)
    if not user:
        abort(401, description="User not found")
    return user

# --- Ride Management Blueprint Implementation ---

from datetime import datetime

def validate_ride_data(data):
    required_fields = ['origin', 'destination', 'date', 'time', 'seats', 'price']
    for field in required_fields:
        if field not in data:
            return f"Missing required field: {field}"
    try:
        datetime.strptime(data['date'], '%Y-%m-%d')
    except ValueError:
        return "Invalid date format, expected YYYY-MM-DD"
    try:
        datetime.strptime(data['time'], '%H:%M')
    except ValueError:
        return "Invalid time format, expected HH:MM"
    if not isinstance(data['seats'], int) or data['seats'] < 1:
        return "Seats must be a positive integer"
    if not (isinstance(data['price'], int) or isinstance(data['price'], float)) or data['price'] < 0:
        return "Price must be a non-negative number"
    return None

@rides_bp.route('/create', methods=['POST'])
def create_ride():
    user = authenticate_request()
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify({"error": "Invalid JSON payload"}), 400

    validation_error = validate_ride_data(data)
    if validation_error:
        return jsonify({"error": validation_error}), 400

    ride_id = str(uuid.uuid4())
    ride = {
        "id": ride_id,
        "driver_id": user["id"],
        "origin": data["origin"],
        "destination": data["destination"],
        "date": data["date"],
        "time": data["time"],
        "seats": data["seats"],
        "price": data["price"],
        "booked_seats": 0,
        "passengers": [],
        "status": "available"
    }
    _rides[ride_id] = ride
    logger.info(f"User {user['id']} created ride {ride_id}")
    return jsonify({"message": "Ride created successfully", "ride_id": ride_id}), 201

@rides_bp.route('/search', methods=['GET'])
def search_rides():
    origin = request.args.get('origin', '').strip().lower()
    destination = request.args.get('destination', '').strip().lower()
    date = request.args.get('date', '').strip()

    if not origin or not destination or not date:
        return jsonify({"error": "origin, destination, and date query parameters are required"}), 400

    try:
        datetime.strptime(date, '%Y-%m-%d')
    except ValueError:
        return jsonify({"error": "Invalid date format, expected YYYY-MM-DD"}), 400

    results = []
    for ride in _rides.values():
        if (ride["origin"].lower() == origin and
            ride["destination"].lower() == destination and
            ride["date"] == date and
            ride["status"] == "available" and
            ride["booked_seats"] < ride["seats"]):
            results.append({
                "id": ride["id"],
                "driver_id": ride["driver_id"],
                "origin": ride["origin"],
                "destination": ride["destination"],
                "date": ride["date"],
                "time": ride["time"],
                "seats_available": ride["seats"] - ride["booked_seats"],
                "price": ride["price"]
            })

    return jsonify({"rides": results})

@rides_bp.route('/book/<ride_id>', methods=['POST'])
def book_ride(ride_id):
    user = authenticate_request()
    ride = _rides.get(ride_id)
    if not ride:
        return jsonify({"error": "Ride not found"}), 404
    if ride["status"] != "available":
        return jsonify({"error": "Ride is not available for booking"}), 400
    if ride["booked_seats"] >= ride["seats"]:
        return jsonify({"error": "No seats available"}), 400
    if user["id"] == ride["driver_id"]:
        return jsonify({"error": "Driver cannot book their own ride"}), 400
    if user["id"] in ride["passengers"]:
        return jsonify({"error": "User already booked this ride"}), 400

    ride["booked_seats"] += 1
    ride["passengers"].append(user["id"])
    logger.info(f"User {user['id']} booked seat on ride {ride_id}")
    return jsonify({"message": "Ride booked successfully"})

@rides_bp.route('/details/<ride_id>', methods=['GET'])
def ride_details(ride_id):
    user = authenticate_request()
    ride = _rides.get(ride_id)
    if not ride:
        return jsonify({"error": "Ride not found"}), 404

    # Only driver or passengers can view ride details
    if user["id"] != ride["driver_id"] and user["id"] not in ride["passengers"]:
        return jsonify({"error": "Unauthorized to view ride details"}), 403

    ride_info = {
        "id": ride["id"],
        "driver_id": ride["driver_id"],
        "origin": ride["origin"],
        "destination": ride["destination"],
        "date": ride["date"],
        "time": ride["time"],
        "seats": ride["seats"],
        "booked_seats": ride["booked_seats"],
        "price": ride["price"],
        "passengers": ride["passengers"],
        "status": ride["status"]
    }
    return jsonify({"ride": ride_info})

# --- Messaging Blueprint Implementation ---

@messages_bp.route('/send', methods=['POST'])
def send_message():
    user = authenticate_request()
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify({"error": "Invalid JSON payload"}), 400

    ride_id = data.get('ride_id')
    recipient_id = data.get('recipient_id')
    content = data.get('content', '').strip()

    if not ride_id or not recipient_id or not content:
        return jsonify({"error": "ride_id, recipient_id, and content are required"}), 400

    ride = _rides.get(ride_id)
    if not ride:
        return jsonify({"error": "Ride not found"}), 404

    # Only participants of the ride can message each other
    participants = set(ride["passengers"])
    participants.add(ride["driver_id"])
    if user["id"] not in participants or recipient_id not in participants:
        return jsonify({"error": "Unauthorized to message this user for this ride"}), 403

    message_id = str(uuid.uuid4())
    message = {
        "id": message_id,
        "ride_id": ride_id,
        "sender_id": user["id"],
        "recipient_id": recipient_id,
        "content": content,
        "timestamp": datetime.utcnow().isoformat() + "Z"
    }
    _messages.setdefault(ride_id, []).append(message)
    logger.info(f"User {user['id']} sent message to {recipient_id} for ride {ride_id}")
    return jsonify({"message": "Message sent", "message_id": message_id})

@messages_bp.route('/history/<ride_id>', methods=['GET'])
def message_history(ride_id):
    user = authenticate_request()
    ride = _rides.get(ride_id)
    if not ride:
        return jsonify({"error": "Ride not found"}), 404

    participants = set(ride["passengers"])
    participants.add(ride["driver_id"])
    if user["id"] not in participants:
        return jsonify({"error": "Unauthorized to view messages for this ride"}), 403

    messages = _messages.get(ride_id, [])
    # Filter messages to only those where user is sender or recipient
    filtered = [m for m in messages if user["id"] in (m["sender_id"], m["recipient_id"])]

    return jsonify({"messages": filtered})

# --- Admin Controls Blueprint Implementation ---

def admin_required(func):
    def wrapper(*args, **kwargs):
        user = authenticate_request()
        # For demo, assume user with email 'admin@carpool.app' is admin
        if user.get("email") != "admin@carpool.app":
            abort(403, description="Admin privileges required")
        return func(*args, **kwargs)
    wrapper.__name__ = func.__name__
    return wrapper

@admin_bp.route('/users', methods=['GET'])
@admin_required
def list_users():
    users_list = []
    for u in _users.values():
        users_list.append({
            "id": u["id"],
            "email": u.get("email"),
            "social_provider": u.get("social_provider"),
            "profile": u.get("profile", {})
        })
    return jsonify({"users": users_list})

@admin_bp.route('/rides', methods=['GET'])
@admin_required
def list_rides():
    rides_list = list(_rides.values())
    return jsonify({"rides": rides_list})

@admin_bp.route('/reports', methods=['POST'])
@admin_required
def create_report():
    data = request.get_json(force=True, silent=True)
    if not data:
        return jsonify({"error": "Invalid JSON payload"}), 400

    report_type = data.get('type')
    description = data.get('description', '').strip()
    if not report_type or not description:
        return jsonify({"error": "type and description are required"}), 400

    report_id = str(uuid.uuid4())
    _admin_reports[report_id] = {
        "id": report_id,
        "type": report_type,
        "description": description,
        "created_at": datetime.utcnow().isoformat() + "Z"
    }
    logger.info(f"Admin created report {report_id} of type {report_type}")
    return jsonify({"message": "Report created", "report_id": report_id}), 201

@admin_bp.route('/reports', methods=['GET'])
@admin_required
def list_reports():
    return jsonify({"reports": list(_admin_reports.values())})

# Entrypoint guard with CLI argument parsing and port selection

def parse_args():
    parser = argparse.ArgumentParser(description="Carpool Flask Server")
    parser.add_argument('--host', type=str, default='0.0.0.0', help='Host to listen on')
    parser.add_argument('--port', type=int, help='Port to listen on')
    return parser.parse_args()

def select_port():
    # Priority: CLI arg > PREVIEW_SERVER_PORT > PORT > random available port (3000-3999)
    port_env_vars = ['PREVIEW_SERVER_PORT', 'PORT']
    for env_var in port_env_vars:
        port_str = os.environ.get(env_var)
        if port_str and port_str.isdigit():
            port = int(port_str)
            if 1 <= port <= 65535:
                return port
    # Random port fallback
    return random.randint(3000, 3999)

app = create_app()

if __name__ == "__main__":
    args = parse_args()
    host = args.host
    port = args.port if args.port else select_port()
    logger.info(f"Starting Carpool Flask server on {host}:{port}")
    # Critical: debug=False to avoid multiprocessing semaphore leaks
    app.run(host=host, port=port, debug=False)