import sqlite3
from flask import Flask, render_template, redirect, url_for, request
from flask_login import LoginManager, login_user, login_required, logout_user, UserMixin
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

@app.route('/')
def placeholder():
    return "Welcome to Crossfire!"

if __name__ == '__main__':
    app.run(debug=True)
    