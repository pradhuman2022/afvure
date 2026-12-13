from flask import Flask, request

import auth
from media.convert import render

app = Flask(__name__)
auth.install(app)


@app.get("/health")
def health():
    return "ok"


@app.post("/convert")
def convert():
    return render(request.get_data())
