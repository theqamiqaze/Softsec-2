from flask import Flask, render_template, redirect, url_for, request, flash, abort, send_file, session
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy import String, Text, ForeignKey, Integer, DateTime
from flask_login import LoginManager, login_user, login_required, logout_user, UserMixin, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from datetime import datetime, timedelta
from cryptography.fernet import Fernet
import io
import qrcode
import os
import pyotp
import secrets

load_dotenv()
app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY", secrets.token_urlsafe(32))
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, "sqlite.db")
print(f"[DB] Using SQLite file at: {DB_PATH}")

# Encryption key for OTP secrets
fernet_key = os.getenv("FERNET_KEY", Fernet.generate_key().decode())
fernet = Fernet(fernet_key.encode())

app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_PATH}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db = SQLAlchemy(app)

MAX_ATTEMPTS = 5
LOCKOUT_TIME = timedelta(minutes=5)

login_manager = LoginManager()
login_manager.init_app(app)

class User(UserMixin,db.Model):
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(unique=True)
    password: Mapped[str]
    failed_attempts: Mapped[int] = mapped_column(Integer, default=0)
    lockout_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    lockout_ip: Mapped[str]
    user_otp_secret: Mapped[str | None] = mapped_column(String(32), nullable=True)
    otp_enabled: Mapped[bool] = mapped_column(nullable=True)

    posts: Mapped[list["Post"]] = relationship("Post", back_populates="user")

    def __init__(self, username, password):
        self.username = username
        self.password = generate_password_hash(password)

class Post(UserMixin,db.Model):
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(100), nullable=False, default="Untitled") 
    content: Mapped[str] = mapped_column(String(1000), nullable=False, default="No Content")

    user_id: Mapped[int] = mapped_column(ForeignKey("user.id"), nullable=False)
    user: Mapped["User"] = relationship("User", back_populates="posts")


with app.app_context():
    db.drop_all()
    db.create_all()

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route("/register", methods=["POST"])
def register():
    _username = request.form.get("username", "").strip()
    _password = request.form.get("password", "")
    if(not _username or not _password):
        flash("Both username and password are required.", "error")
        return redirect(url_for("index"))
    
    existing = db.session.execute(
        db.select(User).where(User.username == _username)
    ).scalar_one_or_none()

    if existing:
        flash("User already exists. Try logging in or choose another username.", "error")
        return redirect(url_for("index"))

    new_user = User(username=_username, password=_password)
    db.session.add(new_user)
    db.session.commit()
    login_user(new_user)

    flash("Registration successful", "success")
    return redirect(url_for("setup_2fa")) 

@app.route("/new-post", methods=["GET", "POST"])
@login_required
def new_post():
    if(request.method == "POST"):
        _title = request.form["title"]
        _content = request.form["content"]

        if _title and _content:
            post = Post(
                title=_title,
                content=_content,
                user=current_user
            )

            db.session.add(post)
            db.session.commit()
            return redirect(url_for("index"))
        return redirect(url_for("new_post"))
    return render_template("blog_form.html")

@app.route("/post/<int:post_id>/delete", methods=["POST"])
@login_required
def delete_post(post_id: int):
    post = db.session.get(Post, post_id)
    if not post:
        abort(404)

    if post.user_id != current_user.id:
        abort(403)

    db.session.delete(post)
    db.session.commit()
    return redirect(url_for("index"))


@app.route("/protected")
@login_required
def protected():
    return "Logged in!"

@app.route("/logout", methods=["POST"])
@login_required
def logout():
    logout_user()
    return redirect(url_for("index"))

@app.route("/")
def index():
    posts = Post.query.order_by(Post.id.desc()).all()
    return render_template("index.html", posts=posts)

@app.route("/qr", methods=["GET"])
# Generate the 2fa registrationg QR-code
def qr():
    if not current_user.user_otp_secret:
        current_user.user_otp_secret = fernet.encrypt(pyotp.random_base32().encode()).decode()

        db.session.commit()
    
    totp = pyotp.TOTP(fernet.decrypt(current_user.user_otp_secret.encode()).decode())
    uri = totp.provisioning_uri(name=current_user.username, issuer_name="Crossfire")

    qr = qrcode.make(uri)
    buffer = io.BytesIO()
    qr.save(buffer)
    buffer.seek(0)

    return send_file(buffer, mimetype="image/png")

@app.route("/setup-2fa", methods=["GET"])
@login_required
def setup_2fa():
    return render_template("setup_2fa.html")
@app.route("/login", methods=["POST"])
def login():
    _username = request.form["username"]
    _password = request.form["password"]

    user = db.session.execute(db.select(User).where(User.username==_username)).scalar() # Just getting the user that  is logging in
    if user and check_password_hash(user.password, _password) and user.otp_enabled:
        session["pending_user_id"] = user.id
        return redirect(url_for("verify_2fa"))
    elif user and check_password_hash(user.password, _password) and not user.otp_enabled:
        login_user(user)
    return redirect(url_for("index"))

@app.route("/verify_2fa", methods=["GET","POST"])
def verify_2fa():
    if(request.method == "POST"):
        if(current_user.is_anonymous):
            user_id = session["pending_user_id"] # Get user id from login path
            if not user_id:
                flash("Session expired or user does not exis!")
                return redirect(url_for("index"))
            user = User.query.get(user_id)
            if not user:
                flash("User not found. Please register before logging in!")
                return redirect(url_for("index"))
                
            totp_input = request.form.get("totp_field") # 2fa password entered by user
            totp = pyotp.TOTP(fernet.decrypt(user.user_otp_secret.encode()).decode())
            if(totp.verify(totp_input, valid_window=1) and user.otp_enabled): # Check if entered 2fa password is valid
                login_user(user)
                session.pop("pending_user_id", None)
                db.session.commit()    
                login_user(user)
                print("TOTP IS VALID")
                session.pop('_flashes', None)
                return redirect(url_for("index"))
            else:
                print(f"CURRENT OTP: {totp.now()}, INPUTTED OTP: {totp_input}")
                print(f"TOTP VERIFICATION FAILED: 2FA check is {totp.verify(totp_input)}, 2FA enabled is: {user.otp_enabled}")
                flash("2FA failed. Try again or contact support!")
                return redirect(url_for("verify_2fa"))
        else:
            totp_input = request.form.get("totp_field") # 2fa password entered by user
            totp = pyotp.TOTP(fernet.decrypt(current_user.user_otp_secret.encode()).decode())
            print(f"CURRENT OTP: {totp.now()}, INPUTTED OTP: {totp_input}")
            if(totp.verify(totp_input, valid_window=1)): # Check if entered 2fa password is valid
                current_user.otp_enabled = True
                db.session.commit()    
                login_user(current_user)
                print("TOTP IS VALID")
                session.pop('_flashes', None)
                return redirect(url_for("index"))
            else:
                print(f"TOTP VERIFICATION FAILED: {totp.verify(totp_input)}")
                flash("2FA failed. Try again or contact support!")
                return redirect(url_for("verify_2fa"))
    return render_template("totp_form.html")


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
