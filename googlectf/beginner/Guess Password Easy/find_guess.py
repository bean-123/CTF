import hashlib

i = 0
while True:
    guess = str(i)
    digest = hashlib.sha256(guess.encode()).digest()
    if digest[0] == 0:
        print("Found guess:", guess)
        break
    i += 1