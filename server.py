# server.py
# FlexFN License Server (stateless - sin base de datos)
# Endpoint:
#   GET /validate?token=<token>

from flask import Flask, request, jsonify
from datetime import datetime, timezone
import os
import jwt  # PyJWT

app = Flask(__name__)

SECRET_KEY = os.environ.get("SECRET_KEY", "CAMBIA_ESTA_CLAVE_SUPER_SECRETA")
ALGORITHM = "HS256"

def days_left_from_exp(exp_timestamp):
    if exp_timestamp is None:
        return -1
    now = datetime.now(timezone.utc)
    exp_dt = datetime.fromtimestamp(exp_timestamp, tz=timezone.utc)
    delta = exp_dt - now
    return max(delta.days, 0)

@app.route("/")
def index():
    return jsonify({"status": "Server is running", "message": "FlexFN License Server (stateless)"}), 200

@app.route("/validate", methods=["GET"])
def validate():
    token = request.args.get("token", "").strip()
    if not token:
        return jsonify({"valid": False, "days_left": 0, "message": "Missing token"}), 400

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"verify_exp": False})
    except jwt.InvalidTokenError as e:
        return jsonify({"valid": False, "days_left": 0, "message": f"Invalid token: {str(e)}"}), 401

    exp = payload.get("exp")
    if exp is None:
        return jsonify({"valid": True, "days_left": -1, "message": "Unlimited"}), 200

    now_ts = int(datetime.now(timezone.utc).timestamp())
    if now_ts > exp:
        return jsonify({"valid": False, "days_left": 0, "message": "Expired"}), 200

    days_left = days_left_from_exp(exp)
    return jsonify({"valid": True, "days_left": days_left, "message": "Active"}), 200

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))  # Render define PORT automáticamente
    app.run(host="0.0.0.0", port=port)
