import pyotp
from flask import Blueprint, render_template, flash, redirect, url_for, session
from flask_limiter.util import get_remote_address
from flask_login import login_user
from markupsafe import Markup

from accounts.forms import RegistrationForm, LoginForm
from config import User, db, limiter

accounts_bp = Blueprint('accounts', __name__, template_folder='templates')


@accounts_bp.route('/registration', methods=['GET', 'POST'])
def registration():
    form = RegistrationForm()

    if form.validate_on_submit():

        queryEmail = User.query.filter_by(email=form.email.data).first()
        if queryEmail:
            flash('Email already exists', category="danger")
            return render_template('accounts/registration.html', form=form)

        new_user = User(email=form.email.data,
                        firstname=form.firstname.data,
                        lastname=form.lastname.data,
                        phone=form.phone.data,
                        password=form.password.data
                        )

        new_user.uri = pyotp.TOTP(new_user.mfa_key).provisioning_uri(name=new_user.email, issuer_name=new_user.firstname)

        db.session.add(new_user)
        db.session.commit()

        flash('Account created. You must enable Multi-Factor Authentication first to login.', category='success')
        return render_template('accounts/setup_mfa.html', secret=new_user.mfa_key, uri=new_user.uri)

    else:
        print(form.errors)

    return render_template('accounts/registration.html', form=form)


@accounts_bp.route('/login', methods=['GET', 'POST'])
@limiter.limit('20/minute')
def login():
    form = LoginForm()

    if not session.get('attempts'):
        session['attempts'] = 0

    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()

        if user:
            if user.verify_pin(form.pin.data):
                if not user.enable_mfa:
                    user.enable_mfa = True
                    db.session.commit()

            if user.verify_password(form.password.data):
                if not user.enable_mfa:
                    flash('You have not enabled Multi-Factor Authentication. Please enable it first to log in.',
                        category='danger')
                    user.uri = pyotp.TOTP(user.mfa_key).provisioning_uri(name=user.email,
                                                                                 issuer_name=user.firstname)
                    return render_template('accounts/setup_mfa.html', secret=user.mfa_key, uri=user.uri)

                session['attempts'] = 0
                flash('Account Logged In', category='success')
                return redirect(url_for('posts.posts'))

        session['attempts'] += 1
        if session['attempts'] >= 3:
            flash('Number of incorrect login attempts exceeded.', category="danger")
            session['attempts'] = 0
            return render_template('accounts/Login.html')

        attemptsLeft = str(3 - session['attempts'])
        flash(f'Your login details are incorrect. Please try again. Attempts remaining: {attemptsLeft}',
              category="danger")
        return render_template('accounts/login.html', form=form)

    return render_template('accounts/login.html', form=form)


@accounts_bp.route('/account')
def account():
    return render_template('accounts/account.html')
