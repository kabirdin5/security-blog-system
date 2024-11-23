from flask import Blueprint, render_template, flash
from flask_login import login_required
from sqlalchemy import desc, asc

from config import roles_required, Log, User, db

security_bp = Blueprint('security', __name__, template_folder='templates')


@security_bp.route('/security')
@login_required
@roles_required('sec_admin')
def security():
    """
    Reference: https://www.quora.com/How-can-I-read-the-last-line-from-a-log-file-in-Python
    """
    user = User.query.order_by(desc('id')).all()
    logInfo = Log.query.order_by(asc('id'))
    with open('logger', 'r') as file:
        logReader = file.readlines()
    logs = logReader[-10:]
    return render_template('security/security.html', logs=logs, logInfo=logInfo, user=user)
