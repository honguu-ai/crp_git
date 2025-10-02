from string import ascii_lowercase, ascii_uppercase

def atbash(text: str) -> str:
    """아트바쉬 암호 (암호화/복호화 동일)"""
    result = []
    for ch in text:
        if ch.isupper():
            idx = ascii_uppercase.index(ch)
            result.append(ascii_uppercase[25 - idx])
        elif ch.islower():
            idx = ascii_lowercase.index(ch)
            result.append(ascii_lowercase[25 - idx])
        else:
            result.append(ch)
    return ''.join(result)


plain = "Attack at Dawn!"
cipher = atbash(plain)

print("원문 :", plain)
print("암호화:", cipher)
print("복호화:", atbash(cipher))
