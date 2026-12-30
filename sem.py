
from flask import Flask, request
import sqlite3
import subprocess

app = Flask(__name__)

# Vulnerability 1: SQL Injection
@app.route("/user")
def get_user():
    username = request.args.get("username")

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)

    return str(cursor.fetchall())


# Vulnerability 2: Command Injection
@app.route("/ping")
def ping():
    ip = request.args.get("ip")

    result = subprocess.check_output(
        "ping -c 1 " + ip,
        shell=True
    )

    return result.decode()


# Vulnerability 3: Hardcoded Secret
SECRET_KEY = "my_super_secret_password_123"


# Vulnerability 4: Debug Mode Enabled
if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
