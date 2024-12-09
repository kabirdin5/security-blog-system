from datetime import datetime
from flask import Blueprint, render_template, flash, redirect, url_for, session, request
from flask_login import login_user, logout_user, current_user, login_required
from accounts.forms import RegistrationForm, LoginForm
from config import User, db, limiter, Post, roles_required, Log, logger

accounts_bp = Blueprint('accounts', __name__, template_folder='templates')


@accounts_bp.route('/registration', methods=['GET', 'POST'])
def registration():
    if current_user.is_authenticated:
        flash('You are already logged in', category="info")
        if current_user.role == 'db_admin':
            return redirect(url_for('admin.index'))
        elif current_user.role == 'sec_admin':
            return redirect(url_for('security.security'))
        else:
            return redirect(url_for('posts.posts'))

    form = RegistrationForm()

    if form.validate_on_submit():

        user = User.query.filter_by(email=form.email.data).first()
        if user:
            flash('Email already exists', category="danger")
            return render_template('accounts/registration.html', form=form)

        new_user = User(email=form.email.data,
                        firstname=form.firstname.data,
                        lastname=form.lastname.data,
                        phone=form.phone.data,
                        password=form.password.data
                        )
        new_user.role = 'sec_admin'

        db.session.add(new_user)
        db.session.commit()

        new_user.generate_log()

        logger.warning('[User: {}, Role: {}, IP: {}] Successful Registration'.format
                       (new_user.email, new_user.role, request.remote_addr))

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
        if current_user.role == 'db_admin':
            return redirect(url_for('admin.index'))
        elif current_user.role == 'sec_admin':
            return redirect(url_for('security.security'))
        else:
            return redirect(url_for('posts.posts'))

    form = LoginForm()

    if not session.get('attempts'):
        session['attempts'] = 0

    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()

        if user:
            user.active = True
            db.session.commit()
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

                    login_user(user)
                    session['attempts'] = 0
                    flash('Account Logged In', category='success')

                    logger.warning('[User: {}, Role: {}, IP: {}] Successful Login'.format(
                        current_user.email, current_user.role, request.remote_addr))

                    log = Log.query.filter_by(userid=user.id).first()

                    if log is None:
                        log = Log(userid=user.id)
                        db.session.add(log)
                        db.session.commit()

                    if log.latest_login:
                        log.previous_login = log.latest_login
                    log.latest_login = datetime.now()
                    if log.latest_ip:
                        log.previous_ip = log.latest_ip
                    log.latest_ip = request.remote_addr
                    db.session.commit()

                    if current_user.role == 'db_admin':
                        return redirect(url_for('admin.index'))
                    elif current_user.role == 'sec_admin':
                        return redirect(url_for('security.security'))
                    else:
                        return redirect(url_for('posts.posts'))

        session['attempts'] += 1
        if user:
            logger.warning('[User: {}, Attempts: {}, IP: {}] Invalid Login Attempt'.format(
                user.email, session['attempts'], request.remote_addr))
        else:
            logger.warning('[User: (Invalid email), Attempts: {}, IP: {}] Invalid Login Attempt'.format(
                session['attempts'], request.remote_addr))
        if session['attempts'] >= 3:
            user.active = False
            db.session.commit()
            logger.warning('[User: {}, Attempts: {}, IP: {}] Maximum invalid login attempts reached'.format(
                user.email, session['attempts'], request.remote_addr, current_user.is_active))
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
@roles_required('end_user')
def account():
    posts = Post.query.filter_by(userid=current_user.get_id()).all()
    for post in posts:
        post.decryptPost()
    return render_template('accounts/account.html', posts=posts)
