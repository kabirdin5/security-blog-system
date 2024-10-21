from flask import Blueprint, render_template, flash, redirect, url_for, session
from flask_limiter.util import get_remote_address
from markupsafe import Markup

from accounts.forms import RegistrationForm, LoginForm
from config import User, db, limiter

accounts_bp = Blueprint('accounts', __name__, template_folder='templates')


@accounts_bp.route('/registration', methods=['GET', 'POST'])
def registration():
    form = RegistrationForm()

    if form.validate_on_submit():

        if User.query.filter_by(email=form.email.data).first():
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

        flash('Account Created', category='success')
        return redirect(url_for('accounts.login'))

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

        queryEmail = User.query.filter_by(email=form.email.data).first()

        if queryEmail is None or not queryEmail.verify_password(form.password.data):
            session['attempts'] += 1

            if session['attempts'] >= 3:
                flash('Number of incorrect login attempts exceeded.', category="danger")
                session['attempts'] = 0
                return render_template('accounts/Login.html')

            attemptsLeft = str(3 - session['attempts'])
            flash('Your login details are incorrect. Please try again. Attempts remaining: ' + attemptsLeft,
                  category="danger")
            return render_template('accounts/login.html', form=form)

        session['attempts'] = 0

        flash('Account Logged In', category='success')
        return redirect(url_for('posts.posts'))

    return render_template('accounts/login.html', form=form)


@accounts_bp.route('/account')
def account():
    return render_template('accounts/account.html')
