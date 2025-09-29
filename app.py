from flask import Flask

app = Flask(__name__)

@app.route('/')
def placeholder():
    return "Welcome to Crossfire!"

if __name__ == '__main__':
    app.run(debug=True)
    