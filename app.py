from flask import Flask, render_template, request, jsonify
from analyzer import analyze_password, generate_passphrase, check_breach_k_anonymity

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # Keep requests small.

@app.get("/")
def index():
    return render_template("index.html")

@app.post("/api/analyze")
def analyze():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    if not isinstance(password, str) or len(password) > 256:
        return jsonify({"error": "Enter a password with at most 256 characters."}), 400
    # The password is analyzed in memory only. It is never logged or stored.
    return jsonify(analyze_password(password))

@app.post("/api/generate")
def generate():
    data = request.get_json(silent=True) or {}
    try:
        count = int(data.get("words", 4))
    except (TypeError, ValueError):
        count = 4
    return jsonify({"passphrase": generate_passphrase(count)})

@app.post("/api/breach-check")
def breach_check():
    data = request.get_json(silent=True) or {}
    password = data.get("password", "")
    if not isinstance(password, str) or not password or len(password) > 256:
        return jsonify({"error": "Enter a valid password to check."}), 400
    # Only the first five characters of the SHA-1 hash are sent to the service.
    result = check_breach_k_anonymity(password)
    return jsonify(result)

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
