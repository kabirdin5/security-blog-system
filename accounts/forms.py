from flask_wtf import FlaskForm, RecaptchaField
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, EqualTo, Length, Regexp


class RegistrationForm(FlaskForm):
    email = StringField(validators=[DataRequired()])
    firstname = StringField(validators=[DataRequired()])
    lastname = StringField(validators=[DataRequired()])
    phone = StringField(validators=[DataRequired()])
    # password = PasswordField(validators=[DataRequired()])
    password = PasswordField(
        validators=[DataRequired(),
                    Length(min=8, max=15, message="Password must be between 8 to 15 characters in length."),
                    Regexp('.*[a-z]', message="Password must contain at least 1 lower case."),
                    Regexp('.*[A-Z]', message="Password must contain at least 1 upper case."),
                    Regexp('.*\d', message="Password must contain at least 1 digit."),
                    Regexp('.*\W', message="Password must contain at least 1 special (non-word) character.")])

    confirm_password = PasswordField(
        validators=[DataRequired(),
                    EqualTo('password', message='Both password fields must be equal!')])

    submit = SubmitField()


class LoginForm(FlaskForm):
    email = StringField(validators=[DataRequired()])
    password = PasswordField(validators=[DataRequired()])
    submit = SubmitField()
    recaptcha = RecaptchaField()
