import socket

HOST = "guess-password-easy.2025-bq.ctfcompetition.com"
PORT = 1337
GUESS = "286"

s = socket.create_connection((HOST, PORT))
f = s.makefile("rwb")

attempt = 0
while True:
    line = f.readline()
    if not line:
        print("Connection closed.")
        break
    text = line.decode(errors="replace")

    if not text.startswith("Password is"):
        # leftover prompt text merged with "Wrong!" or the flag — just show it
        print(text.strip())
        continue

    attempt += 1
    f.write((GUESS + "\n").encode())
    f.flush()

    if attempt % 20 == 0:
        print(f"...still trying, attempt {attempt}")