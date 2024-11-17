import pyotp
from flask import Blueprint, render_template, flash, redirect, url_for, session
from flask_limiter.util import get_remote_address
from flask_login import login_user, logout_user, current_user, login_required
from markupsafe import Markup

from accounts.forms import RegistrationForm, LoginForm
from config import User, db, limiter, Post, login_manager

accounts_bp = Blueprint('accounts', __name__, template_folder='templates')


@accounts_bp.route('/registration', methods=['GET', 'POST'])
def registration():
    if current_user.is_authenticated:
        flash('You are already logged in', category="info")
        return redirect(url_for('posts.posts'))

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
    if current_user.is_authenticated:
        flash('You are already logged in', category="info")
        return redirect(url_for('posts.posts'))

    form = LoginForm()

    if not session.get('attempts'):
        session['attempts'] = 0

    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()

        if user:
            if not user.is_active:
                flash('Your account is not active. Contact administration to reactivate your account',
                      category='danger')
                return render_template('accounts/Login.html', form=form)

            if user.verify_pin(form.pin.data):
                if not user.enable_mfa:
                    user.enable_mfa = True
                    db.session.commit()

            if user.verify_password(form.password.data):
                if not user.enable_mfa:
                    flash('You have not enabled Multi-Factor Authentication. Please enable it first to log in.',
                          category='danger')
                    return render_template('accounts/setup_mfa.html', secret=user.mfa_key, uri=user.uri)

                session['attempts'] = 0
                flash('Account Logged In', category='success')
                login_user(user)

                return redirect(url_for('posts.posts'))

        session['attempts'] += 1
        if session['attempts'] >= 3:
            user.is_active = False
            db.session.commit()
            flash('Number of incorrect login attempts exceeded.', category="danger")
            session['attempts'] = 0
            return render_template('accounts/Login.html')

        attemptsLeft = str(3 - session['attempts'])
        flash(f'Your login details are incorrect. Please try again. Attempts remaining: {attemptsLeft}',
              category="danger")
        return render_template('accounts/login.html', form=form)

    return render_template('accounts/login.html', form=form)


@accounts_bp.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('index'))


@accounts_bp.route('/account')
@login_required
def account():
    posts = Post.query.filter_by(userid=current_user.get_id()).all()
    return render_template('accounts/account.html', posts=posts)
