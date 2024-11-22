from flask_limiter import RateLimitExceeded

from config import app
from flask import render_template

@app.route('/')
def index():
    return render_template('home/index.html')

@app.errorhandler(429)
def errorHandling(e):
    return render_template('errors/error1.html'), 429

if __name__ == '__main__':
    app.run()

