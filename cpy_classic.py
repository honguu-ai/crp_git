# ciphers.py
from string import ascii_lowercase, ascii_uppercase
from typing import Dict

# ---------------------------
# Caesar cipher
# ---------------------------
def caesar_encrypt(plaintext: str, shift: int) -> str:
    """시저 암호화. shift: 정수 (음수 가능)."""
    def shift_char(c):
        if c.isupper():
            return ascii_uppercase[(ascii_uppercase.index(c) + shift) % 26]
        if c.islower():
            return ascii_lowercase[(ascii_lowercase.index(c) + shift) % 26]
        return c
    return ''.join(shift_char(c) for c in plaintext)

def caesar_decrypt(ciphertext: str, shift: int) -> str:
    """시저 복호화 (encrypt의 역)."""
    return caesar_encrypt(ciphertext, -shift)


# ---------------------------
# Monoalphabetic substitution cipher
# ---------------------------
def generate_substitution_from_keyword(keyword: str) -> Dict[str, str]:
    """
    키워드 기반으로 substitution alphabet 생성.
    예: keyword="SECRET" -> 먼저 keyword의 중복 제거한 문자 순서로 알파벳 앞부분 채우고,
    남는 문자들을 알파벳 순서대로 채움.
    반환: 평문 문자 -> 암호 문자 (소문자 기준). 대문자는 별도 처리.
    """
    keyword = ''.join(ch.lower() for ch in keyword if ch.isalpha())
    seen = []
    for ch in keyword:
        if ch not in seen:
            seen.append(ch)
    for ch in ascii_lowercase:
        if ch not in seen:
            seen.append(ch)
    # seen은 암호 알파벳 (평문 a->seen[0], b->seen[1], ...)
    mapping = {plain: cipher for plain, cipher in zip(ascii_lowercase, seen)}
    return mapping

def mono_encrypt(plaintext: str, mapping: Dict[str, str]) -> str:
    """모노알파벳 암호화. mapping은 평문소문자 -> 암호소문자."""
    inv_map_upper = {k.upper(): v.upper() for k, v in mapping.items()}
    inv_map_lower = mapping
    def sub(c):
        if c.isupper():
            return inv_map_upper.get(c, c)
        if c.islower():
            return inv_map_lower.get(c, c)
        return c
    return ''.join(sub(c) for c in plaintext)

def mono_decrypt(ciphertext: str, mapping: Dict[str, str]) -> str:
    """모노알파벳 복호화. mapping은 평문->암호 이므로 역매핑 사용."""
    reverse = {v: k for k, v in mapping.items()}
    rev_upper = {k.upper(): v.upper() for k, v in reverse.items()}
    rev_lower = reverse
    def sub(c):
        if c.isupper():
            return rev_upper.get(c, c)
        if c.islower():
            return rev_lower.get(c, c)
        return c
    return ''.join(sub(c) for c in ciphertext)


# ---------------------------
# Vigenère cipher
# ---------------------------
def _extend_key_for_text(key: str, text: str) -> str:
    """비제네르 키를 텍스트의 알파문자 길이에 맞게 확장(비문자 무시)."""
    key = ''.join(k for k in key if k.isalpha())
    if not key:
        raise ValueError("키는 알파벳 문자가 최소 하나 포함되어야 합니다.")
    key = key.lower()
    extended = []
    ki = 0
    for ch in text:
        if ch.isalpha():
            extended.append(key[ki % len(key)])
            ki += 1
        else:
            extended.append(None)  # 자리 맞추기 위해 None 사용
    return extended

def vigenere_encrypt(plaintext: str, key: str) -> str:
    """Vigenere 암호화. key: 문자열(영문). 비영문 문자는 그대로 유지."""
    key_stream = _extend_key_for_text(key, plaintext)
    result = []
    for ch, k in zip(plaintext, key_stream):
        if not ch.isalpha():
            result.append(ch)
            continue
        shift = ord(k) - ord('a')
        if ch.isupper():
            base = ord('A')
            result.append(chr((ord(ch) - base + shift) % 26 + base))
        else:
            base = ord('a')
            result.append(chr((ord(ch) - base + shift) % 26 + base))
    return ''.join(result)

def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """Vigenere 복호화."""
    key_stream = _extend_key_for_text(key, ciphertext)
    result = []
    for ch, k in zip(ciphertext, key_stream):
        if not ch.isalpha():
            result.append(ch)
            continue
        shift = ord(k) - ord('a')
        if ch.isupper():
            base = ord('A')
            result.append(chr((ord(ch) - base - shift) % 26 + base))
        else:
            base = ord('a')
            result.append(chr((ord(ch) - base - shift) % 26 + base))
    return ''.join(result)




plain = "Attack at dawn! Meet at 0900."
print("원문:", plain)

# Caesar
s = 3
c_caesar = caesar_encrypt(plain, s)
print("\n--- Caesar ---")
print("암호:", c_caesar)
print("복호:", caesar_decrypt(c_caesar, s))

# Monoalphabetic (keyword)
keyword = "SECRET"
mapping = generate_substitution_from_keyword(keyword)
c_mono = mono_encrypt(plain, mapping)
print("\n--- Monoalphabetic (keyword='SECRET') ---")
print("암호:", c_mono)
print("복호:", mono_decrypt(c_mono, mapping))

# Vigenere
key = "LEMON"
c_vig = vigenere_encrypt(plain, key)
print("\n--- Vigenere (key='LEMON') ---")
print("암호:", c_vig)
print("복호:", vigenere_decrypt(c_vig, key))
