from flask import Flask

app = Flask(__name__)

@app.route("/login", methods=["POST"])
def login():
    # VULNERABLE: No CSRF protection on POST endpoint
    return "Logged in"

if __name__ == "__main__":
    app.run()
