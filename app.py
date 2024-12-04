from config import app
from flask import render_template

@app.route('/')
def index():
    return render_template('home/index.html')

@app.errorhandler(429)
def errorHandling(e):
    return render_template('errors/requestOverload.html'), 429

@app.errorhandler(400)
def errorHandling(e):
    return render_template('errors/badRequest.html'), 400

#@app.errorhandler(404)
#def errorHandling(e):
 #   return render_template('errors/notFound.html'), 404

@app.errorhandler(501)
def errorHandling(e):
    return render_template('errors/notImplemented.html'), 501


if __name__ == '__main__':
    app.run()

