from flask import Flask, render_template, redirect, url_for, request, flash, abort, send_file, session
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy import String, Text, ForeignKey, Integer, DateTime
from flask_login import LoginManager, login_user, login_required, logout_user, UserMixin, current_user
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from datetime import datetime, timedelta
from cryptography.fernet import Fernet
from authlib.integrations.flask_client import OAuth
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

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    storage_uri="memory://",
    default_limits=["150 per hour","20 per minute"]
)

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

# Real OAuth2 provider (GitHub)
oauth = OAuth(app)
oauth.register(
    name="github",
    client_id=os.getenv("GITHUB_CLIENT_ID"),
    client_secret=os.getenv("GITHUB_CLIENT_SECRET"),
    access_token_url="https://github.com/login/oauth/access_token",
    authorize_url="https://github.com/login/oauth/authorize",
    api_base_url="https://api.github.com/",
    client_kwargs={"scope": "read:user user:email"},
)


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

    # For Oauth2
    github_id: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)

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
@limiter.limit("5 per 5 minutes")
def login():
    _username = request.form["username"]
    _password = request.form["password"]

    user = db.session.execute(db.select(User).where(User.username==_username)).scalar() # Just getting the user that is logging in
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
                flash("Session expired or user does not exist!")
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

# OAuth2 routes for GitHub
@app.route("/login/github", methods=["GET"], endpoint="login_github")
def login_github():
    redirect_uri = os.getenv("OAUTH_REDIRECT_BASE", "http://127.0.0.1:5000") + url_for("github_callback")
    return oauth.github.authorize_redirect(redirect_uri)


@app.route("/auth/callback", methods=["GET"])
def github_callback():
    # handle “Cancel” etc.
    if request.args.get("error"):
        flash(f"GitHub OAuth error: {request.args.get('error_description') or request.args.get('error')}", "error")
        return redirect(url_for("index"))

    try:
        token = oauth.github.authorize_access_token()
    except Exception as e:
        flash(f"OAuth token exchange failed: {e}", "error")
        return redirect(url_for("index"))

    if not token:
        flash("OAuth token exchange returned no token.", "error")
        return redirect(url_for("index"))

    # profile + (try) verified primary email
    try:
        profile = oauth.github.get("user").json()
        emails  = oauth.github.get("user/emails").json()
    except Exception as e:
        flash(f"Failed to fetch GitHub profile/emails: {e}", "error")
        return redirect(url_for("index"))

    email = next((e["email"] for e in emails if e.get("primary") and e.get("verified")), None)
    gh_id = str(profile.get("id"))
    username = profile.get("login") or (email.split("@")[0] if email else f"github_{gh_id}")

    # find or create user
    user = User.query.filter_by(github_id=gh_id).first()
    if not user and email:
        user = User.query.filter_by(username=email).first()

    if not user:
        user = User(username=email or username, password=os.urandom(8).hex())
        user.github_id = gh_id
        db.session.add(user)
    else:
        if not user.github_id:
            user.github_id = gh_id

    try:
        db.session.commit()
    except Exception as e:
        db.session.rollback()
        flash(f"Database error while saving OAuth user: {e}", "error")
        return redirect(url_for("index"))

    login_user(user)

    return redirect(url_for("index"))

# Mock OAuth2 provider for assignment test script
if os.getenv("ENABLE_MOCK_OAUTH", "").lower() in ("1", "true", "yes"):
    from urllib.parse import urlencode
    import time

    AUTH_CODES = {}     # code -> {client_id, redirect_uri, exp, used}
    ACCESS_TOKENS = {}  # token -> {sub, exp}

    MOCK_CLIENT_ID = os.getenv("MOCK_CLIENT_ID", "YOUR_CLIENT_ID")
    MOCK_CLIENT_SECRET = os.getenv("MOCK_CLIENT_SECRET", "YOUR_CLIENT_SECRET")

    def _now(): return int(time.time())

    @app.route("/approve_auth", methods=["POST"])
    def approve_auth():
        client_id = request.form.get("client_id")
        redirect_uri = request.form.get("redirect_uri")
        if client_id != MOCK_CLIENT_ID or not redirect_uri:
            abort(400, "invalid_client or missing redirect_uri")

        code = secrets.token_urlsafe(24)
        AUTH_CODES[code] = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "exp": _now() + 300,  # 5 minutes
            "used": False,
        }

        location = f"{redirect_uri}?{urlencode({'code': code, 'state': 'dummy'})}"
        return redirect(location, code=302)

    @app.route("/token", methods=["POST"])
    def token():
        code = request.form.get("code")
        redirect_uri = request.form.get("redirect_uri")
        client_id = request.form.get("client_id")
        client_secret = request.form.get("client_secret")

        data = AUTH_CODES.get(code)
        if not data or data["used"] or data["exp"] < _now():
            abort(400, "invalid_grant")
        if client_id != MOCK_CLIENT_ID or client_secret != MOCK_CLIENT_SECRET:
            abort(401, "invalid_client")
        if redirect_uri != data["redirect_uri"]:
            abort(400, "redirect_uri mismatch")

        data["used"] = True
        token = secrets.token_urlsafe(32)
        ACCESS_TOKENS[token] = {"sub": "demo_user", "exp": _now() + 3600}
        return {"access_token": token, "token_type": "Bearer", "expires_in": 3600}

    @app.route("/protected_resource", methods=["GET"])
    def protected_resource():
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            abort(401)
        token = auth.split(" ", 1)[1]
        meta = ACCESS_TOKENS.get(token)
        if not meta or meta["exp"] < _now():
            abort(401)
        return {"message": "Hello from protected resource!", "user": meta["sub"]}

    # Ensuring the script's REDIRECT_URI exist so the GET isn't a 404
    @app.route("/callback", methods=["GET"])
    def mock_callback_landing():
        return "Authorization code received.", 200

if __name__ == "__main__":
    app.run(debug=True, use_reloader=False, host="127.0.0.1", port=5000)
