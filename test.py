"""INTENTIONALLY FLAWED code to test SonarQube and Gitleaks.
Do not use it in a real application. Delete it after testing.
"""
import hashlib
import sqlite3
import subprocess

import requests

# Fake, random value for testing secret detection. It is not a real key.
api_key = "q7Xk29LmPz4RtV8wNc3JbY6hDf1GsA5e"

DB_PASSWORD = "admin123"


def find_user(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # SQL injection
    cursor.execute("SELECT * FROM users WHERE name = '" + username + "'")
    return cursor.fetchall()


def ping(host):
    # Command injection
    subprocess.call("ping -c 1 " + host, shell=True)


def hash_password(password):
    # Weak hash
    return hashlib.md5(password.encode()).hexdigest()


def fetch(url):
    # TLS certificate check disabled
    return requests.get(url, verify=False)


def calculate(expression):
    # Arbitrary code execution
    return eval(expression)


def add_item(item, items=[]):
    # Mutable default argument
    items.append(item)
    return items


def check(value):
    # Identical branches
    if value > 10:
        return "high"
    else:
        return "high"


def compare(a):
    # Identical expressions on both sides
    if a == a:
        return True
    return False


def read_file(path):
    unused = 42
    try:
        f = open(path)
        return f.read()
    except:
        pass
