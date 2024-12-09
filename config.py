import base64
import logging
import re
from functools import wraps

from flask import Flask, url_for, flash, redirect, render_template, request

from flask_admin import Admin
from flask_admin.contrib.sqla import ModelView
from flask_admin.menu import MenuLink
import secrets
import pyotp
import os

from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
from flask_talisman import Talisman
from sqlalchemy import MetaData
from datetime import datetime
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_qrcode import QRcode
from flask_login import LoginManager, current_user
from flask_login import UserMixin
from flask_bcrypt import Bcrypt
from cryptography.fernet import Fernet
from hashlib import scrypt
from dotenv import load_dotenv

app = Flask(__name__)

# SECRET KEY FOR FLASK FORMS
app.config['SECRET_KEY'] = secrets.token_hex(16)

load_dotenv('storedData.env')
echo = os.getenv('SQLALCHEMY_ECHO')
trackModif = os.getenv('SQLALCHEMY_TRACK_MODIFICATIONS')
rPublicKey = os.getenv('RECAPTCHA_PUBLIC_KEY')
rPrivateKey = os.getenv('RECAPTCHA_PRIVATE_KEY')

echo = True if echo[0] == 'T' else False
trackModif = True if trackModif[0] == 'T' else False

# DATABASE CONFIGURATION
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('SQLALCHEMY_DATABASE_URI')  # location of database
app.config['SQLALCHEMY_ECHO'] = echo  # SQL commands will be output to console
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = trackModif  # prevents signal being made after each change
app.config['RECAPTCHA_PUBLIC_KEY'] = rPublicKey
app.config['RECAPTCHA_PRIVATE_KEY'] = rPrivateKey
app.config['FLASK_ADMIN_FLUID_LAYOUT'] = True

metadata = MetaData(
    naming_convention={
        "ix": 'ix_%(column_0_label)s',
        "uq": "uq_%(table_name)s_%(column_0_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
        "pk": "pk_%(table_name)s"
    }
)

csp = {
    'script-src': [
        'https://www.google.com/recaptcha/',
        'https://www.gstatic.com/recaptcha/'
        'https://cdn.jsdelivr.net/npm/bootstrap@5.2.2/dist/js/bootstrap.bundle.min.js'
    ],

    'frame-src': [
        'https://www.google.com/recaptcha/',
        'https://recaptcha.google.com/recaptcha/'
    ],
}


talisman = Talisman(app, content_security_policy=csp)


bcrypt = Bcrypt(app)

db = SQLAlchemy(app, metadata=metadata)
migrate = Migrate(app, db)
qrcode = QRcode(app)

login_manager = LoginManager()
login_manager.login_view = 'accounts.login'
login_manager.login_message = 'You must be logged in to access this page.'
login_manager.login_message_category = 'info'
login_manager.init_app(app)


@login_manager.user_loader
def load_user(id):
    return User.query.get(int(id))


# DATABASE TABLES
class Post(db.Model):
    __tablename__ = 'posts'

    id = db.Column(db.Integer, primary_key=True)
    userid = db.Column(db.Integer, db.ForeignKey('users.id'))
    created = db.Column(db.DateTime, nullable=False)
    title = db.Column(db.Text, nullable=False)
    body = db.Column(db.Text, nullable=False)
    user = db.relationship("User", back_populates="posts")

    def __init__(self, userid, title, body):
        self.created = datetime.now()
        self.userid = userid
        cipher = current_user.storedCipher()
        self.title = cipher.encrypt(title.encode()).decode()
        self.body = cipher.encrypt(body.encode()).decode()

    def update(self, title, body):
        self.created = datetime.now()
        self.title = title
        self.body = body
        db.session.commit()

    def encryptPost(self, title, body):
        cipher = current_user.storedCipher()
        self.title = cipher.encrypt(title.encode()).decode()
        self.body = cipher.encrypt(body.encode()).decode()
        db.session.commit()

    def decryptPost(self):
        cipher = current_user.storedCipher()
        self.title = cipher.decrypt(self.title.encode()).decode()
        self.body = cipher.decrypt(self.body.encode()).decode()


class User(db.Model, UserMixin):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)

    # User authentication information.
    email = db.Column(db.String(100), nullable=False, unique=True)
    password = db.Column(db.String(100), nullable=False)

    # User information
    firstname = db.Column(db.String(100), nullable=False)
    lastname = db.Column(db.String(100), nullable=False)
    phone = db.Column(db.String(100), nullable=False)

    mfa_key = db.Column(db.String(100), nullable=False, default=pyotp.random_base32())
    enable_mfa = db.Column(db.Boolean(), nullable=False, default=False)
    uri = db.Column(db.String(300), nullable=True)

    # User posts
    posts = db.relationship("Post", order_by=Post.id, back_populates="user")

    log = db.relationship("Log", uselist=False, back_populates="user")

    active = db.Column(db.Boolean(), nullable=False, default=True)

    role = db.Column(db.String(), nullable=False, default='end_user')

    salt = db.Column(db.String(100), nullable=False)

    def __init__(self, email, firstname, lastname, phone, password):
        self.email = email
        self.firstname = firstname
        self.lastname = lastname
        self.phone = phone
        self.password = bcrypt.generate_password_hash(password)
        self.mfa_key = pyotp.random_base32()
        self.enable_mfa = False
        self.uri = pyotp.TOTP(self.mfa_key).provisioning_uri(name=self.email, issuer_name="CSC2031")
        self.role = 'end_user'
        self.salt = base64.b64encode(secrets.token_bytes(32)).decode()

    def storedCipher(self):
        key = scrypt(password=self.password,
                     salt=self.salt.encode(),
                     n=2048,
                     r=8,
                     p=1,
                     dklen=32)
        return Fernet(base64.b64encode(key))

    def verify_password(self, givenPassword):
        return bcrypt.check_password_hash(self.password, givenPassword)

    def verify_pin(self, givenPin):
        totp = pyotp.TOTP(self.mfa_key)
        return totp.verify(givenPin)

    def mfaEnabled(self):
        return self.enable_mfa

    @property
    def is_active(self):
        return self.active

    def generate_log(self):
        log = Log(userid=self.id)
        db.session.add(log)
        db.session.commit()


class Log(db.Model):
    __tablename__ = 'logs'

    id = db.Column(db.Integer, primary_key=True)
    userid = db.Column(db.Integer, db.ForeignKey('users.id'))
    registration = db.Column(db.DateTime, nullable=False)
    latest_login = db.Column(db.DateTime, nullable=True)
    previous_login = db.Column(db.DateTime, nullable=True)
    latest_ip = db.Column(db.String(), nullable=True)
    previous_ip = db.Column(db.String(), nullable=True)

    user = db.relationship("User", back_populates="log")

    def __init__(self, userid):
        self.userid = userid
        self.registration = datetime.now()


# DATABASE ADMINISTRATOR
class MainIndexLink(MenuLink):
    def get_url(self):
        return url_for('index')


class PostView(ModelView):
    def is_accessible(self):
        return current_user.is_authenticated and current_user.role == 'db_admin'

    def inaccessible_callback(self, name, **kwargs):
        if current_user.is_authenticated:
            logger.warning('[User: {}, Role: {}, URL Requested: {}, IP: {}] Unauthorised role access attempt'.format(
                current_user.email, current_user.role, request.url, request.remote_addr))
            return render_template('errors/unauthorised.html')
        flash('Administrator access required', category='danger')
        return redirect(url_for('accounts.login'))

    column_display_pk = True
    column_hide_backrefs = False
    column_list = ('id', 'userid', 'created', 'title', 'body', 'user')
    can_create = False
    can_edit = False
    can_delete = False

class UserView(ModelView):
    def is_accessible(self):
        return current_user.is_authenticated and current_user.role == 'db_admin'

    def inaccessible_callback(self, name, **kwargs):
        if current_user.is_authenticated:
            logger.warning('[User: {}, Role: {}, URL Requested: {}, IP: {}] Unauthorised role access attempt'.format(
                current_user.email, current_user.role, request.url, request.remote_addr))
            return render_template('errors/unauthorised.html')
        flash('Administrator access required', category='danger')
        return redirect(url_for('accounts.login'))

    column_display_pk = True
    column_hide_backrefs = False
    column_list = (
        'id', 'email', 'password', 'firstname', 'lastname', 'phone', 'role', 'mfa_key', 'enable_mfa', 'salt', 'posts')


def roles_required(*roles):
    def inner_decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if current_user.role not in roles:
                logger.warning(
                    '[User: {}, Role: {}, URL Requested: {}, IP: {}] Unauthorised role access attempt'.format(
                        current_user.email, current_user.role, request.url, request.remote_addr))
                return render_template('errors/unauthorised.html')
            return f(*args, **kwargs)

        return wrapped

    return inner_decorator


conditions = {
    'SQL Injection': [re.compile(r'.*\bUnion\b', re.IGNORECASE),
                        re.compile(r'.*\bSelect\b', re.IGNORECASE),
                        re.compile(r'.*\bInsert\b', re.IGNORECASE),
                        re.compile(r'.*\bDrop\b', re.IGNORECASE),
                        re.compile(r'.*\bAlter\b', re.IGNORECASE),
                        re.compile(r'.*\b;\b', re.IGNORECASE),
                        re.compile(r'.*\b`\b', re.IGNORECASE),
                        re.compile(r".*\b'\b", re.IGNORECASE)],
    'XXS': [re.compile(r'.*<script>', re.IGNORECASE),
            re.compile(r'.*<iframe>', re.IGNORECASE),
            re.compile(r'.*\b%3Cscript%3E\b', re.IGNORECASE),
            re.compile(r'.*\b%3Ciframe%3E\b', re.IGNORECASE)],
    'Path Traversal': [re.compile(r'.*\.\./.*', re.IGNORECASE),
                        re.compile(r'.*\.\..*', re.IGNORECASE),
                        re.compile(r'.*\b%2e%2e%2f\b', re.IGNORECASE),
                        re.compile(r'.*\b%2e%2e/\b', re.IGNORECASE),
                        re.compile(r'.*\b\.\.%2f\b', re.IGNORECASE)]
}
@app.before_request
def waf_function_name():
    for attack_type, attack_pattern in conditions.items():
        for pattern in attack_pattern:
            if pattern.search(request.path) or pattern.search(request.query_string.decode()):
                return render_template('errors/attack.html', label=attack_type)


logger = logging.getLogger('Log')
handler = logging.FileHandler('logger', 'a')
formatter = logging.Formatter('%(asctime)s : %(message)s', '%d/%m/%Y %I:%M:%S %p')
handler.setFormatter(formatter)
logger.addHandler(handler)
handler.setLevel(logging.WARNING)

admin = Admin(app, name='DB Admin', template_mode='bootstrap4')
admin._menu = admin._menu[1:]
admin.add_link(MainIndexLink(name='Home Page'))
admin.add_view(PostView(Post, db.session))
admin.add_view(UserView(User, db.session))

# Rate Limiting
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=["500 per day"]
)

# Import Blueprints
from accounts.views import accounts_bp
from posts.views import posts_bp
from security.views import security_bp

# Register Blueprints
app.register_blueprint(accounts_bp)
app.register_blueprint(posts_bp)
app.register_blueprint(security_bp)
