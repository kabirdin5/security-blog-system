from flask_wtf import FlaskForm, RecaptchaField
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired, EqualTo, Length, Regexp, Email


class RegistrationForm(FlaskForm):
    email = StringField(validators=[DataRequired(), Email(message="Email address not valid.")])
    firstname = StringField(validators=[DataRequired(), Regexp('^[a-zA-Z-]+$',
                                                        message="First name must only contain letters or hyphens (-)")])
    lastname = StringField(validators=[DataRequired(), Regexp('^[a-zA-Z-]+$',
                                                        message="Last name must only contain letters or hyphens (-)")])
    phone = StringField(validators=[DataRequired(),
                                    Regexp('^(02\d-\d{8}|011\d-\d{7}|01\d1-\d{7}|01\d{3}-\d{5,6})$',
                                           message = 'Phone number must follow the E.164 standards')])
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
    pin = StringField(validators=[DataRequired()])
    submit = SubmitField()
    # recaptcha = RecaptchaField()
