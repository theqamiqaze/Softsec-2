from flask import Flask, render_template, redirect, url_for, request, flash, abort
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy import String, Text, ForeignKey, Integer, DateTime
from flask_login import LoginManager, login_user, login_required, logout_user, UserMixin, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from datetime import datetime, timedelta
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

    flash("Registration successful — you can now log in.", "success")
    return redirect(url_for("index")) 

@app.route("/login", methods=["POST"])
def login():
    _username = request.form["username"]
    _password = request.form["password"]

    user: User = db.session.execute(db.select(User).where(User.username==_username)).scalar()
    
    now = datetime.now()

    if not user:
        flash("User does not exist","error")
        return redirect(url_for("index"))
    if user.lockout_until and user.lockout_until > now:
        flash("User is timed out, try again later", "error")
        return redirect(url_for("index"))

    if check_password_hash(user.password, _password):
        user.failed_attempts = 0
        flash("logged in!","success")
        login_user(user)

    else:
        user.failed_attempts += 1
        if user.failed_attempts>=MAX_ATTEMPTS:
            user.lockout_until = now + LOCKOUT_TIME
            user.failed_attempts = 0
            flash(f"password is incorrect. timed out","error")
        else:
            flash(f"password is incorrect. {MAX_ATTEMPTS-user.failed_attempts} attempts remaining","error")
        db.session.commit()
    return redirect(url_for("index"))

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

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
