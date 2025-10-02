from flask import Flask, render_template, redirect, url_for, request
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import Mapped, mapped_column
from flask_login import LoginManager, login_user, login_required, logout_user, UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
import os

load_dotenv()
app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "sqlite.db")
print(f"[DB] Using SQLite file at: {DB_PATH}")

app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_PATH}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager = LoginManager()
login_manager.init_app(app)

class User(UserMixin,db.Model):
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(unique=True)
    password: Mapped[str]

    def __init__(self, username, password):
        self.username = username
        self.password = generate_password_hash(password)

with app.app_context():
    db.create_all()

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        _username = request.form["username"]
        _password = request.form["password"]
        new_user = User(username=_username, password=_password)

        if db.session.execute(db.select(User).where(User.username==new_user.username)).scalar():
            return "User already exists!"

        db.session.add(new_user)
        db.session.commit()
        return redirect(url_for("login"))
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        _username = request.form["username"]
        _password = request.form["password"]

        user = db.session.execute(db.select(User).where(User.username==_username)).scalar()
        if user and check_password_hash(user.password, _password):
            login_user(user)
            return redirect(url_for("protected"))

    return render_template("login.html")

@app.route("/protected")
@login_required
def protected():
    return "Logged in!"

@app.route("/logout")
@login_required
def logout():
    logout_user()
    return "Logged out!"

@app.route("/")
def index():
    return render_template("index.html")

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
