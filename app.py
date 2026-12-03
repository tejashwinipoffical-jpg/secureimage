from flask import Flask, render_template, request, send_file, send_from_directory
from cryptography.fernet import Fernet, InvalidToken
import hashlib
import base64
import os

app = Flask(__name__)

ENCRYPTED_FOLDER = "encrypted"
os.makedirs(ENCRYPTED_FOLDER, exist_ok=True)


def make_key(password):
    key = hashlib.sha256(password.encode()).digest()
    return base64.urlsafe_b64encode(key)


@app.route("/")
def home():
    return render_template("login.html")


@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")


@app.route("/encrypt", methods=["GET", "POST"])
def encrypt():
    if request.method == "GET":
        return render_template("encrypt.html")

    image = request.files.get("image")
    password = request.form.get("key")

    if not image or not password:
        return "Please select an image and enter an encryption key."

    key = make_key(password)
    cipher = Fernet(key)

    data = image.read()
    encrypted_data = cipher.encrypt(data)

    encrypted_name = image.filename + ".enc"
    encrypted_path = os.path.join(
        ENCRYPTED_FOLDER,
        encrypted_name
    )

    with open(encrypted_path, "wb") as file:
        file.write(encrypted_data)

    return send_file(
        encrypted_path,
        as_attachment=True,
        download_name=encrypted_name
    )


@app.route("/decrypt", methods=["GET", "POST"])
def decrypt():
    if request.method == "GET":
        return render_template("decrypt.html")

    encrypted_file = request.files.get("encrypted_file")
    password = request.form.get("key")

    if not encrypted_file or not password:
        return "Please select an encrypted file and enter the decryption key."

    try:
        key = make_key(password)
        cipher = Fernet(key)

        encrypted_data = encrypted_file.read()
        original_data = cipher.decrypt(encrypted_data)

        filename = encrypted_file.filename

        if filename.endswith(".enc"):
            filename = filename[:-4]

        output_path = os.path.join(
            ENCRYPTED_FOLDER,
            "decrypted_" + filename
        )

        with open(output_path, "wb") as file:
            file.write(original_data)

        return send_file(
            output_path,
            as_attachment=True,
            download_name=filename
        )

    except InvalidToken:
        return "Wrong encryption key or invalid encrypted file."
        
@app.route("/history")
def history():
    files = os.listdir(ENCRYPTED_FOLDER)
    return render_template("history.html", files=files)

@app.route("/delete/<filename>", methods=["POST"])
def delete_file(filename):
    file_path = os.path.join(ENCRYPTED_FOLDER, filename)

    if os.path.exists(file_path):
        os.remove(file_path)

    return render_template(
        "history.html",
        files=os.listdir(ENCRYPTED_FOLDER)
    )

@app.route("/security")
def security():
    return render_template("security.html")

@app.route("/download/<filename>")
def download_file(filename):
    return send_from_directory(
        ENCRYPTED_FOLDER,
        filename,
        as_attachment=True
    )
@app.route("/project-info")
def project_info():
    return render_template("project_info.html")

if __name__ == "__main__":
    app.run(debug=True)